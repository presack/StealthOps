"""StealthService mixin: urlscan.io search and stored-result analysis (never contacts the site).

Methods move here unchanged from the old single-file service.py; the class is
assembled in stealthops/service/__init__.py.
"""

from __future__ import annotations

import hashlib
from typing import Any
from urllib.parse import urlparse

from stealthops import budget, cache, decode, entities as ent, fingerprints, noise
from stealthops.extract import (
    TRACKER_SHAPED,
    find_contacts,
    find_indicators,
    find_trackers,
    page_flags,
    urlscan_tracker_query,
)
from stealthops.utils import redact_obj, refang

from stealthops.service._common import (
    COMMON_SCRIPT_HOSTS,
    DEFAULT_LIST_CAP,
    MAX_LIST_CAP,
    RESULT_LIST_CAP,
    URLSCAN_DECODED_CAP,
    URLSCAN_DECODED_CHARS,
    URLSCAN_INDICATOR_CAP,
    URLSCAN_RESULT_LIST_CAP,
    URLSCAN_RESULT_TTL,
    URLSCAN_SCRIPT_MAX_BYTES,
    _UUID_RE,
    _decode_page,
    _fit_count,
    _iso,
    _platform_registrable,
)
from stealthops.service.registration import _TRACKER_ALT_PIVOTS


class UrlscanToolsMixin:

    def urlscan_search(self, query: str, limit: int = 25, cursor: str | None = None, defang: bool = False,
                       fresh: bool = False, distinct: str | None = None) -> dict[str, Any]:
        """Search urlscan.io's index of existing scans (never submits a scan)."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import urlscan
            self._refresh_keys()
            q = refang(str(query or "").strip())
            if not q:
                return self._envelope("urlscan_search", query, error="empty_query")
            if len(q) > 1000:
                return self._envelope("urlscan_search", q[:80], error="query_too_long")
            if distinct and str(distinct).lower() not in ("domain", "ip", "apex", "apex_domain"):
                return self._envelope("urlscan_search", q, error="distinct must be 'domain', 'apex' or 'ip'")
            original = q
            rewritten, verified = urlscan_tracker_query(q)
            if rewritten:
                q = rewritten  # a bare tracker ID never matches; filename: does
            reason = self._skip_reason("urlscan", "domain")
            if reason:
                return self._envelope("urlscan_search", q, error=reason)
            size = max(1, min(int(limit or 25), 100))
            cache_key = f"{q.encode('utf-8').hex()}\x1f{size}\x1f{cursor or ''}"  # hex: cache.py lower-cases keys
            hit = None if fresh else cache.get(cache_key, "urlscan:search")
            cached_at = None
            if hit:
                payload, fetched = hit
                cached_at = _iso(fetched)
            else:
                if self.enforce_budgets:
                    self._wait_for_minute_budget("urlscan")
                    verdict = budget.check("urlscan")
                    if not verdict.allowed:
                        return self._envelope("urlscan_search", q, error="budget_exhausted",
                                              quota={"urlscan": budget.snapshot("urlscan")})
                payload = {"error": "missing_api_key"}
                for key in self.manager._keys.get("urlscan", []):
                    payload = urlscan.search(q, key, size=size, search_after=cursor)
                    budget.record("urlscan")
                    err = str(payload.get("error") or "")
                    if not any(code in err for code in ("http 401", "http 403", "http 429")):
                        break
                payload = redact_obj(payload, self._secrets())
                if not payload.get("error"):
                    cache.put(cache_key, "urlscan:search", payload)
            error = payload.get("error")
            found: list[dict[str, Any]] = []
            for scan in payload.get("scans") or []:
                link, when = scan.get("result_link"), scan.get("time")
                for etype, value, relation in (("url", scan.get("url"), "scanned page URL"),
                                               ("domain", scan.get("domain"), "scanned page domain"),
                                               ("ip", scan.get("ip"), "scanned page IP"),
                                               ("asn", scan.get("asn"), "scanned page ASN")):
                    if value and ent.classify(str(value)) == etype:
                        found.append(ent._entity(etype, str(value), "urlscan", relation, link=link,
                                                 first_seen=when, last_seen=when))
            entry = {"ok": not error, "class": "passive-third-party", "cached_at": cached_at,
                     "data": payload, "error": error}
            warnings = [f"urlscan: {error}"] if error else []
            extra: dict[str, Any] = {}
            if rewritten:
                extra["query_rewritten_from"] = original
                warnings.append(f"bare tracker ID rewritten to {q!r} (urlscan matches tracker IDs only through the "
                                f"script URL that loads them){'' if verified else '; this pattern is unverified'}")
                if not error and not payload.get("total"):
                    warnings.append("no scans loaded this tag by its own script URL. Sites often load GA4 through a "
                                    "GTM container, so the G- ID never appears in a URL: search the page's GTM- ID "
                                    "instead, or " + _TRACKER_ALT_PIVOTS)
            elif TRACKER_SHAPED.match(original) and not error and not payload.get("total"):
                warnings.append("tracker-shaped query returned nothing: urlscan doesn't index bare tracker IDs, and "
                                "page text (text.content) needs a paid plan. G-/AW-/GTM- IDs are found through "
                                "filename:\"js?id=<ID>\" / filename:\"gtm.js?id=<ID>\"; Universal Analytics (UA-) "
                                "and Meta pixel IDs don't appear in a loader URL. Instead " + _TRACKER_ALT_PIVOTS)
            if distinct:
                field = {"domain": "domain", "ip": "ip", "apex": "apex_domain", "apex_domain": "apex_domain"}.get(
                    str(distinct).lower())
                if not field:
                    return self._envelope("urlscan_search", q, error="distinct must be 'domain', 'apex' or 'ip'")
                groups: dict[str, dict[str, Any]] = {}
                platform_split = 0
                for scan in payload.get("scans") or []:
                    value = scan.get(field)
                    if field == "apex_domain" and scan.get("domain"):
                        # urlscan's apex uses ICANN suffixes only, so every customer of a shared
                        # platform (*.b-cdn.net, *.pages.dev) lands in one group; the PSL's private
                        # section gives each customer their own registrable name.
                        own = _platform_registrable(str(scan["domain"]))
                        if own and own != value:
                            value = own
                            platform_split += 1
                    if not value:
                        continue
                    g = groups.setdefault(str(value), {"value": str(value), "scans": 0, "first_scan": scan.get("time"),
                                                       "last_scan": scan.get("time"),
                                                       "example": scan.get("result_link")})
                    g["scans"] += 1
                    when = str(scan.get("time") or "")
                    if when and when < str(g["first_scan"] or "~"):
                        g["first_scan"] = when
                    if when > str(g["last_scan"] or ""):
                        g["last_scan"], g["example"] = when, scan.get("result_link")
                rows = sorted(groups.values(), key=lambda g: (-g["scans"], g["value"]))
                extra["distinct"] = {"field": field, "values": len(rows), "scans_examined": len(payload.get("scans") or []),
                                     "groups": rows}
                if platform_split:
                    extra["distinct"]["platform_subdomains_split"] = platform_split
                    warnings.append(f"{platform_split} scans on shared platforms (PSL private suffixes such as "
                                    "pages.dev) were grouped per customer name, not under the platform's apex")
                warnings.append(f"distinct {field}s over this page only ({len(payload.get('scans') or [])} scans): "
                                "use limit=100 and page with the cursor to cover more")
            if payload.get("total") == 10000:
                warnings.append("total=10000 is urlscan's count ceiling: read it as 10,000 or more")
            scans = payload.get("scans") or []
            if self.max_result_bytes is not None and scans and not error:
                # Too many rows to return whole: keep whole rows and continue from the last one kept,
                # instead of letting the size cap drop rows that no cursor can reach.
                keep = _fit_count(scans, self.max_result_bytes // 2)
                if keep < len(scans):
                    keep = min(keep, RESULT_LIST_CAP)  # the size cap never cuts below this: the cursor holds
                if keep < len(scans) and scans[keep - 1].get("sort"):
                    payload = dict(payload, scans=scans[:keep], returned=keep, has_more=True,
                                   next_cursor=scans[keep - 1]["sort"])
                    warnings.append(f"page cut to {keep} of {len(scans)} scans to fit the result size: nothing is "
                                    "lost, continue with the cursor (StealthService(max_result_bytes=None) returns "
                                    "whole pages)")
                    entry["data"] = payload
            if payload.get("has_more"):
                warnings.append(f"more results: call again with cursor={payload.get('next_cursor')!r}")
            return self._envelope("urlscan_search", q, target_type="query", results={"urlscan": entry},
                                  entities=ent.dedupe(found), warnings=warnings, defang=defang,
                                  quota={"urlscan": budget.snapshot("urlscan")}, cap=MAX_LIST_CAP,
                                  result_cap=size, next_cursor=payload.get("next_cursor"), **extra)
        return self._safe("urlscan_search", query, run)

    # ------------------------------------------------------------ urlscan stored results

    def _urlscan_analyze(self, label: str, url: str | None, body: bytes, truncated: bool) -> dict[str, Any]:
        text, encoding = _decode_page(body, truncated=truncated)
        item: dict[str, Any] = {"source": label, "url": url, "sha256": hashlib.sha256(body).hexdigest(),
                                "encoding": encoding,
                                "bytes": len(body), "truncated": truncated,
                                "trackers": find_trackers(text), "contacts": find_contacts(text)}
        found = find_indicators(text)
        item["indicators"] = {k: v[:URLSCAN_INDICATOR_CAP] for k, v in found.items() if v}
        if label in ("main document", "dom"):
            item.update(page_flags(text))
        if label == "main document" and not truncated:
            fp = fingerprints.page_fingerprints(body)
            fp["shodan_queries"] = [fingerprints.shodan_query("html_hash", fp["html_hash"])]
            if "title_hash" in fp:
                fp["shodan_queries"].insert(0, fingerprints.shodan_query("title_hash", fp["title_hash"]))
            item["fingerprints"] = fp
        payloads = []
        for d in decode.decode_payloads(text)[:URLSCAN_DECODED_CAP]:
            inner = find_indicators(d["_full"])
            view = {k: v for k, v in d.items() if k != "_full"}
            view["decoded"] = str(view["decoded"])[:URLSCAN_DECODED_CHARS]
            view["truncated"] = len(d["_full"]) > URLSCAN_DECODED_CHARS
            if any(inner.values()):
                view["indicators"] = {k: v[:URLSCAN_INDICATOR_CAP] for k, v in inner.items() if v}
            trackers = find_trackers(d["_full"])
            if trackers:
                view["trackers"] = trackers
            payloads.append(view)
        item["decoded_payloads"] = payloads
        return item

    def _urlscan_collect(self, uuid_: str, key: str, include_dom: bool, scripts: bool,
                         max_scripts: int, include_body: bool = True) -> dict[str, Any]:
        from stealthops.enrichment.providers import urlscan
        res = urlscan.result(uuid_, key)
        if res.get("error"):
            return res
        analysis: list[dict[str, Any]] = []
        partial: dict[str, str] = {}
        reqs = res.get("requests") or []
        main = next((r for r in reqs if r.get("type") == "Document" and r.get("sha256")), None)
        if main and include_body:
            body, err = urlscan.response_body(main["sha256"], key)
            if body:
                analysis.append(self._urlscan_analyze("main document", main.get("url"), body, err == "truncated"))
            elif err:
                partial["main_document"] = err
        if include_dom:
            body, err = urlscan.dom(uuid_, key)
            if body:
                analysis.append(self._urlscan_analyze("dom", res.get("page", {}).get("url"), body, err == "truncated"))
            elif err:
                partial["dom"] = err
        skipped_libs = 0
        if scripts:
            apex = str(res.get("page", {}).get("apexDomain") or "").lower()
            seen: set[str] = set()
            cands = []
            for r in reqs:
                if r.get("type") != "Script" or not r.get("sha256") or r["sha256"] in seen:
                    continue
                seen.add(r["sha256"])
                host = (urlparse(str(r.get("url") or "")).hostname or "").lower()
                if any(host == h or host.endswith("." + h) for h in COMMON_SCRIPT_HOSTS):
                    skipped_libs += 1
                    continue
                if (r.get("size") or 0) > URLSCAN_SCRIPT_MAX_BYTES:
                    continue
                cands.append((0 if apex and (host == apex or host.endswith("." + apex)) else 1, r))
            cands.sort(key=lambda c: c[0])
            for _, r in cands[:max(0, min(int(max_scripts or 0), 25))]:
                body, err = urlscan.response_body(r["sha256"], key, URLSCAN_SCRIPT_MAX_BYTES)
                if body:
                    analysis.append(self._urlscan_analyze("script", r.get("url"), body, err == "truncated"))
                elif err:
                    partial[f"script {r.get('url')}"[:120]] = err
            res["scripts_analyzed"] = min(len(cands), max(0, min(int(max_scripts or 0), 25)))
            res["scripts_not_analyzed"] = max(0, len(cands) - res["scripts_analyzed"])
            res["common_library_scripts_skipped"] = skipped_libs
        res["analysis"] = analysis
        if partial:
            res["partial_errors"] = partial
        return res

    def urlscan_result(self, uuid: str, dom: bool = True, scripts: bool = True, max_scripts: int = 10,
                       fresh: bool = False, defang: bool = False, offset: int = 0,
                       limit: int = DEFAULT_LIST_CAP, body: bool = True,
                       requests_limit: int = URLSCAN_RESULT_LIST_CAP) -> dict[str, Any]:
        """Read an existing urlscan.io scan (never the site itself): page, verdicts, redirects, contacted
        hosts, form fields, plus trackers/contacts/indicators and statically decoded inline payloads from
        the stored main document, rendered DOM and scripts.  body=False skips the main-document
        download (with dom=False, scripts=False the whole call is one urlscan request); every response
        SHA-256 is in `hashes`; requests_limit sets how many request rows are returned."""
        def run() -> dict[str, Any]:
            self._refresh_keys()
            m = _UUID_RE.search(str(uuid or "").lower())
            if not m:
                return self._envelope("urlscan_result", uuid, error="give a urlscan scan uuid or result URL")
            u = m.group(0)
            reason = self._skip_reason("urlscan", "url")
            if reason:
                return self._envelope("urlscan_result", u, error=reason)
            n_scripts = max(0, min(int(max_scripts or 0), 25))
            cache_key = f"{u}\x1f{int(bool(dom))}{int(bool(scripts))}{n_scripts}{int(bool(body))}"
            hit = None if fresh else cache.get(cache_key, "urlscan:result", ttl=URLSCAN_RESULT_TTL)
            cached_at = None
            if hit:
                payload, fetched = hit
                cached_at = _iso(fetched)
            else:
                payload = self._keyed_call("urlscan", lambda key: self._urlscan_collect(u, key, dom, scripts, n_scripts,
                                                                                     include_body=bool(body)))
                cache_failed = None
                if not payload.get("error") and not cache.put(cache_key, "urlscan:result", payload):
                    cache_failed = cache.last_error
            error = payload.get("error")
            if error:
                return self._envelope("urlscan_result", u, error=f"urlscan: {error}",
                                      quota={"urlscan": budget.snapshot("urlscan")})
            warnings: list[str] = [f"urlscan: {k}: {v}" for k, v in (payload.get("partial_errors") or {}).items()]
            if not hit and cache_failed:
                warnings.append(f"result could not be cached ({cache_failed}): a repeat call will fetch again")
            page = payload.get("page") or {}
            verdict = payload.get("verdict") or {}
            src = "urlscan"
            when = (payload.get("scan") or {}).get("time")
            found: list[dict[str, Any]] = []

            def add(etype: str, value: Any, relation: str, **extra: Any) -> None:
                v = str(value or "").strip()
                if v and (etype != "domain" or ent.classify(v) == "domain"):
                    e = ent._entity(etype, v, src, relation, first_seen=when, last_seen=when)
                    e.update({k: x for k, x in extra.items() if x is not None})
                    found.append(e)

            add("domain", page.get("domain"), "scanned page host")
            add("ip", page.get("ip"), "scanned page IP")
            for hop in payload.get("redirect_chain") or []:
                add("url", hop, "redirect chain during scan")
            contacted = {str(d).lower() for d in payload.get("domains") or []}
            for d in payload.get("domains") or []:
                add("domain", d, "contacted during scan")
            for ip in payload.get("ips") or []:
                add("ip", ip, "contacted during scan")
            for d in payload.get("link_domains") or []:
                add("domain", d, "linked from page")
            decoded_count = 0
            for item in payload.get("analysis") or []:
                where = item["source"] if item["source"] != "script" else f"script {item.get('url')}"
                found += ent.identifier_entities(item.get("trackers"), item.get("contacts"), src, where=f"urlscan {where}")
                for kind, etype in (("urls", "url"), ("ips", "ip"), ("emails", "email")):
                    for v in (item.get("indicators") or {}).get(kind, []):
                        host = (urlparse(v).hostname or "").lower() if etype == "url" else ""
                        if etype == "url" and (not host or host in contacted):
                            continue  # loaded during the scan: already a domain entity
                        add(etype, v, f"referenced in {where}, not contacted during scan" if etype == "url"
                            else f"mentioned in {where}")
                for d in item.get("decoded_payloads") or []:
                    decoded_count += 1
                    found += [dict(e, extracted_from="decoded_inline_payload")
                              for e in ent.identifier_entities(d.get("trackers"), None, src,
                                                               where=f"decoded {d['method']} payload in {where}")]
                    for kind, etype in (("urls", "url"), ("ips", "ip"), ("emails", "email")):
                        for v in (d.get("indicators") or {}).get(kind, []):
                            add(etype, v, f"decoded {d['method']} payload in {where}",
                                extracted_from="decoded_inline_payload")
                            if etype == "url":
                                h = urlparse(v).hostname or ""
                                add("domain", h, f"host of a URL decoded from a {d['method']} payload in {where}",
                                    extracted_from="decoded_inline_payload")
                if item.get("obfuscated_inline_script"):
                    warnings.append(f"obfuscated inline script in urlscan {where}: "
                                    + ", ".join(item.get("obfuscation_signals") or []))
                if item.get("noscript_decoy_suspected"):
                    warnings.append(f"page shows different content without JavaScript ({where})")
            if decoded_count:
                warnings.append(f"{decoded_count} inline payloads decoded statically (nothing executed): indicators "
                                "from them carry extracted_from=decoded_inline_payload; a decoded string is a lead, "
                                "not proof the page uses it")
            if verdict.get("malicious"):
                warnings.append("urlscan verdict: malicious (" + ", ".join(
                    map(str, (verdict.get("categories") or []) + (verdict.get("brands") or []))) + ")")
            types = [str(t).lower() for t in (payload.get("form_inputs") or {}).get("types") or []]
            if "password" in types:
                warnings.append("the scanned page has a password field" + (
                    f"; urlscan brands: {', '.join(map(str, verdict.get('brands') or []))}" if verdict.get("brands") else ""))
            if when:
                warnings.append(f"this is urlscan's copy from {when}: the live site may differ now")
            entities = noise.tag_entities(ent.dedupe(found), str(page.get("domain") or ""), {})
            entities.sort(key=lambda e: (e.get("extracted_from") != "decoded_inline_payload", bool(e.get("noise"))))
            data = dict(payload)
            hashes = list(data.pop("hashes", None) or [])  # top level: the request-row cap doesn't apply
            return self._envelope("urlscan_result", u, target_type="urlscan_scan",
                                  results={"urlscan": {"ok": True, "class": "passive-third-party",
                                                       "cached_at": cached_at, "data": data, "error": None}},
                                  entities=entities, warnings=warnings, defang=defang, cap=limit, offset=offset,
                                  quota={"urlscan": budget.snapshot("urlscan")},
                                  result_cap=max(1, min(int(requests_limit or URLSCAN_RESULT_LIST_CAP), 2000)),
                                  hashes=hashes)
        return self._safe("urlscan_result", uuid, run)
