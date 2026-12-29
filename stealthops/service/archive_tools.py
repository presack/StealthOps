"""Wayback Machine per-URL tools: wayback_versions / wayback_snapshot (mixed into StealthService).

Both read the Internet Archive only: the archived site is never contacted.  Traffic is the
`thirdparty` routing category (direct in stealth/public, Tor in strict, never a direct fallback
there).  Calls are counted under the `wayback_archive` budget (a per-minute default: archive.org
blocks clients that call too fast).  Snapshot bodies go to the evidence store like active_fetch
bodies (read-only, sha256, never opened).
"""

from __future__ import annotations

import difflib
import html
import json
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from stealthops import budget, cache, evidence, fingerprints, entities as ent, noise
from stealthops.extract import find_contacts, find_trackers, page_flags
from stealthops.utils import refang
from stealthops.service._common import (
    _ASSET_RE,
    _TITLE_RE,
    _body_normalization,
    _decode_page,
    _iso,
    BODY_RETURN_LIMIT,
    DEFAULT_FETCH_BYTES,
    MAX_FETCH_BYTES,
    MAX_LIST_CAP,
    _fit_count,
)

ARCHIVE_BUDGET = "wayback_archive"
VERSIONS_TTL = 86400            # new captures appear; a day is fresh enough
SNAPSHOT_TTL = 30 * 86400       # a capture never changes (the 48 h cache sweep may drop it sooner)
DIFF_MAX_LINES = 400
DIFF_MAX_CHARS = 30_000
_COLLAPSE_RE = re.compile(r"^(digest|none|timestamp:\d{1,2})$")
_BLOCK_TAGS = re.compile(r"<\s*/?\s*(br|p|div|li|tr|td|th|h[1-6]|pre|blockquote|section|article|table|hr|title|"
                         r"body|header|footer|nav|ul|ol|dl|dt|dd)\b[^>]*>", re.I)
_DROP_BLOCKS = re.compile(r"<(script|style|noscript)\b.*?</\1\s*>", re.I | re.S)
_TAG = re.compile(r"<[^>]+>")


def _hex_key(**parts: Any) -> str:
    # cache keys are lower-cased: hex keeps case-sensitive URL paths apart
    return json.dumps(parts, sort_keys=True).encode().hex()


def _visible_lines(text: str, content_type: str) -> list[str]:
    """Lines to compare: visible text for HTML, the text itself otherwise."""
    if "html" in content_type.lower() or text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        text = _DROP_BLOCKS.sub(" ", text)
        text = _BLOCK_TAGS.sub("\n", text)
        text = html.unescape(_TAG.sub(" ", text))
        return [re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in text.splitlines()
                if line.strip()]
    return [line.rstrip() for line in text.splitlines()]


class ArchiveToolsMixin:
    # ----------------------------------------------------------------- helpers

    def _archive_route(self) -> tuple[dict[str, str] | None, dict[str, Any], str | None]:
        """(proxies, route, error).  error is set when strict mode needs Tor and Tor is down."""
        engine = self._engine(True)
        tor = engine.uses_tor("thirdparty")
        route = {"mode": self.route_mode, "passive_only": True, "via": "archive.org", "touches_target": False,
                 "tor_routed": tor, "tor_verified": None, "fallback_used": False}
        try:
            proxies = engine._proxies_for("thirdparty")
        except RuntimeError as exc:
            return None, route, str(exc)
        if proxies:
            route["tor_verified"] = True
            route["exit_ip"] = getattr(self.tor, "last_exit_ip", None)
        return proxies, route, None

    def _archive_call(self, fn: Any) -> dict[str, Any]:
        """One budgeted archive.org operation; every HTTP attempt (retries too) is counted."""
        if self.enforce_budgets:
            self._wait_for_minute_budget(ARCHIVE_BUDGET)
            verdict = budget.check(ARCHIVE_BUDGET)
            if not verdict.allowed:
                return {"error": "budget_exhausted", "window": verdict.window, "resets_at": verdict.resets_at}
        payload = fn()
        calls = payload.get("calls_made") if isinstance(payload, dict) else None
        budget.record(ARCHIVE_BUDGET, calls if isinstance(calls, int) and calls > 0 else 1)
        return payload

    @staticmethod
    def _archive_url(url: str) -> tuple[str | None, str | None]:
        """(clean url, problem).  http(s) URLs or scheme-less host/path; no spaces, ≤2000 chars."""
        clean = refang(str(url or "").strip())
        if not clean:
            return None, "url is required"
        if len(clean) > 2000 or any(ch.isspace() for ch in clean):
            return None, "url must be one URL without spaces (≤2000 characters)"
        probe = clean if "://" in clean else f"http://{clean}"
        parsed = urlparse(probe)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or "." not in parsed.hostname:
            return None, "url must be an http(s) URL or host/path"
        return clean, None

    # ----------------------------------------------------------------- versions

    def wayback_versions(self, url: str, from_date: str | None = None, to_date: str | None = None,
                         collapse: str = "digest", limit: int = 100, cursor: str | None = None,
                         fresh: bool = False, defang: bool = False) -> dict[str, Any]:
        """Archived captures of ONE URL (Wayback CDX exact match, oldest first): timestamp, status,
        mimetype, digest, record_length; a per-digest table (first/last capture) and the points
        where the content changed.  Reads archive.org only; the site is never contacted."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import wayback
            clean, problem = self._archive_url(url)
            if problem:
                return self._envelope("wayback_versions", url, error=problem)
            mode = str(collapse or "digest").strip().lower()
            if not _COLLAPSE_RE.match(mode):
                return self._envelope("wayback_versions", clean, target_type="url",
                                      error='collapse must be "digest", "none" or "timestamp:N"')
            start = wayback.clean_timestamp(from_date) if from_date else None
            end = wayback.clean_timestamp(to_date) if to_date else None
            if (from_date and not start) or (to_date and not end):
                return self._envelope("wayback_versions", clean, target_type="url",
                                      error="from_date/to_date: YYYY, YYYYMMDD, YYYY-MM-DD or YYYYMMDDhhmmss")
            rows = max(1, min(int(limit or 100), 1000))
            proxies, route, route_error = self._archive_route()
            if route_error:
                return self._envelope("wayback_versions", clean, target_type="url", error="tor_unavailable",
                                      detail=route_error, route=route, sent=False)
            key = _hex_key(url=clean, start=start, end=end, collapse=mode, limit=rows, cursor=cursor)
            hit = None if fresh else cache.get(key, "wayback:versions", ttl=VERSIONS_TTL)
            cached_at = None
            if hit:
                raw, fetched = hit
                cached_at = _iso(fetched)
            else:
                raw = self._archive_call(lambda: wayback.versions(clean, start, end, mode, rows, cursor, proxies))
                if not raw.get("error") and not raw.get("partial"):
                    cache.put(key, "wayback:versions", raw)
            warnings: list[str] = []
            if raw.get("error"):
                if raw["error"] == "budget_exhausted":
                    warnings.append(f"wayback_archive budget exhausted ({raw.get('window')}); "
                                    "STEALTHOPS_BUDGET_WAYBACK_ARCHIVE changes the limit")
                entry = {"ok": False, "class": "passive-third-party", "cached_at": None, "error": raw["error"],
                         "data": {"transient": bool(raw.get("transient"))}}
                return self._envelope("wayback_versions", clean, target_type="url", results={"wayback": entry},
                                      warnings=warnings, route=route, error=raw["error"])
            captures = raw.get("captures") or []
            for cap in captures:
                if cap.get("original") in (clean, f"http://{clean}", f"https://{clean}"):
                    cap.pop("original", None)
                cap.pop("snapshot_url", None)  # = view_url_template with the timestamp
            summary = wayback.summarize_versions(captures, collapsed=mode == "digest")
            data: dict[str, Any] = {
                "url": clean,
                "collapse": mode,
                "capture_count": len(captures),
                "first_capture": captures[0]["archived_at"] if captures else None,
                "last_capture": captures[-1]["archived_at"] if captures else None,
                **summary,
                "captures": captures,
                "view_url_template": f"https://web.archive.org/web/<timestamp>/{clean}",
                "record_length_note": "record_length is the archived (compressed) record size, not the page size",
            }
            if mode == "digest":
                data["change_note"] = ("collapse=digest hides back-to-back identical captures: each change "
                                       "happened at or before changed_by; collapse='none' gives the exact "
                                       "bracket (changed_after .. changed_by)")
            if raw.get("partial_error"):
                warnings.append(raw["partial_error"])
            if raw.get("possibly_truncated"):
                data["possibly_truncated"] = True
                warnings.append(f"{len(captures)} captures = limit and the archive sent no resume key: the list may be "
                                "truncated (raise limit, up to 1000, or narrow from_date/to_date)")
            elif raw.get("resume_key"):
                warnings.append(f"more captures: page with cursor=next_cursor (this page has {len(captures)})")
            if not captures:
                warnings.append("no captures of this exact URL in the Wayback Machine"
                                + (" for that date range" if start or end else "")
                                + " (try the http/https or www variant)")
            found = []
            if captures:
                found.append(ent._entity("url", clean, "wayback", f"archived by the Wayback Machine "
                                         f"({len(captures)} capture{'s' if len(captures) != 1 else ''} listed)",
                                         first_seen=data["first_capture"], last_seen=data["last_capture"],
                                         link=f"https://web.archive.org/web/*/{clean}"))
            entry = {"ok": True, "class": "passive-third-party", "cached_at": cached_at, "error": None,
                     "data": data}
            return self._envelope("wayback_versions", clean, target_type="url", results={"wayback": entry},
                                  entities=found, warnings=warnings, route=route, defang=defang,
                                  result_cap=MAX_LIST_CAP, cap=MAX_LIST_CAP,
                                  next_cursor=raw.get("resume_key"))
        return self._safe("wayback_versions", url, run)

    # ----------------------------------------------------------------- URL list

    def wayback_urls(self, domain: str, limit: int = 200, url_offset: int = 0, fresh: bool = False,
                     defang: bool = False) -> dict[str, Any]:
        """Archived URLs under a domain and its subdomains (Wayback CDX, one row per URL with its
        first capture, status and type), plus subdomains and notable paths (admin, login, ...).
        Slow: archive.org answers this in 25-60 s, which is why lookups don't ask for it.  The whole
        list is fetched once and cached; with a result size limit (MCP) the URLs come in pages:
        pass next_url_offset back as url_offset (free, from the cache).  Reads archive.org only."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import wayback
            from stealthops.enrichment.providers._shared import classify_target
            kind, clean = classify_target(refang(str(domain or "").strip()))
            if kind == "url":
                clean = (urlparse(clean).hostname or "").lower()
            elif kind != "domain":
                return self._envelope("wayback_urls", domain, error="domain_required: give a domain (or a URL)")
            rows = max(1, min(int(limit or 200), 1000))
            proxies, route, route_error = self._archive_route()
            if route_error:
                return self._envelope("wayback_urls", clean, target_type="domain", error="tor_unavailable",
                                      detail=route_error, route=route, sent=False)
            key = _hex_key(domain=clean, limit=rows)
            hit = None if fresh else cache.get(key, "wayback:urls", ttl=VERSIONS_TTL)
            cached_at = None
            if hit:
                raw, fetched = hit
                cached_at = _iso(fetched)
            else:
                raw = self._archive_call(lambda: wayback.url_list(clean, rows, proxies))
                if not raw.get("transient") and not raw.get("error"):
                    cache.put(key, "wayback:urls", raw)
            warnings: list[str] = []
            if raw.get("error"):
                if raw["error"] == "budget_exhausted":
                    warnings.append(f"wayback_archive budget exhausted ({raw.get('window')}); "
                                    "STEALTHOPS_BUDGET_WAYBACK_ARCHIVE changes the limit")
                else:
                    warnings.append("Wayback's URL index is slow and often overloaded: try again in a few minutes")
                entry = {"ok": False, "class": "passive-third-party", "cached_at": None, "error": raw["error"],
                         "data": {"transient": bool(raw.get("transient"))}}
                return self._envelope("wayback_urls", clean, target_type="domain", results={"wayback": entry},
                                      warnings=warnings, route=route, error=raw["error"])
            data = {k: v for k, v in raw.items() if k not in ("calls_made", "transient")}
            data["domain"] = clean
            all_urls = list(raw.get("urls") or [])
            start = max(0, int(url_offset or 0))
            page = all_urls[start:]
            if self.max_result_bytes is not None:   # keep the page under the result limit: page on instead
                page = page[:_fit_count(page, self.max_result_bytes // 2)]
            data["urls"] = page
            if start or len(page) < len(all_urls) - start:
                data["urls_shown"] = (f"{start + 1}-{start + len(page)} of {len(all_urls)}" if page
                                      else f"none (url_offset {start} is past the {len(all_urls)} URLs)")
            next_url_offset = start + len(page) if start + len(page) < len(all_urls) else None
            if next_url_offset is not None:
                warnings.append(f"URLs {start + 1}-{start + len(page)} of {len(all_urls)} shown: call again with "
                                f"url_offset={next_url_offset} for the next page (from the cache, no new query)")
            if raw.get("url_discovery_error"):
                warnings.append(raw["url_discovery_error"])
            if raw.get("url_cap_hit") and not raw.get("url_discovery_error"):
                warnings.append(f"{len(raw.get('urls') or [])} URLs = limit: raise limit (up to 1000) for more")
            found = ent.extract("wayback", data)
            entry = {"ok": True, "class": "passive-third-party", "cached_at": cached_at, "error": None,
                     "data": data}
            return self._envelope("wayback_urls", clean, target_type="domain", results={"wayback": entry},
                                  entities=found, warnings=warnings, route=route, defang=defang,
                                  result_cap=max(MAX_LIST_CAP, len(page)), cap=MAX_LIST_CAP,
                                  next_url_offset=next_url_offset)
        return self._safe("wayback_urls", domain, run)

    # ----------------------------------------------------------------- snapshot

    def _snapshot(self, clean: str, ts: str, cap: int, fresh: bool, save: bool, tag: str | None,
                  proxies: dict[str, str] | None, route: dict[str, Any], warnings: list[str],
                  ) -> tuple[dict[str, Any], bytes | None, str | None]:
        """(data or {"error"}, body bytes or None, cached_at) for one capture."""
        from stealthops.enrichment.providers import wayback
        key = _hex_key(url=clean, ts=ts, cap=cap)
        hit = None if fresh else cache.get(key, "wayback:snapshot", ttl=SNAPSHOT_TTL)
        if hit:
            data, fetched = hit
            body = evidence.read_blob(data.get("body_sha256") or "") if data.get("body_sha256") else None
            if body is not None or not data.get("body_sha256"):
                return dict(data), body, _iso(fetched)
        raw = self._archive_call(lambda: wayback.snapshot(clean, ts, cap, proxies))
        if raw.get("error"):
            return raw, None, None
        body: bytes = raw.pop("body")
        ctype = raw.get("content_type") or ""
        text, encoding = _decode_page(body, ctype, truncated=raw["truncated"])
        base = raw.get("original_url") or clean
        data: dict[str, Any] = {k: raw[k] for k in (
            "requested_timestamp", "archived_timestamp", "archived_at", "memento_datetime", "original_url",
            "replay_url", "view_url", "status_code", "content_type", "original_headers", "redirects")}
        data.update({"encoding": encoding, "body_sha256": raw["sha256"], "body_bytes_read": raw["size"],
                     "truncated": raw["truncated"],
                     "sha256_scope": "first body_bytes_read bytes" if raw["truncated"] else "full body"})
        is_html = "html" in ctype.lower() or text.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
        norm: dict[str, Any] = _body_normalization(body) if is_html else {}
        html_hash_norm = norm.pop("_html_hash_normalized", None)
        data.update(norm)
        title = None
        assets: list[str] = []
        if is_html:
            m = _TITLE_RE.search(text)
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:300] if m else None
            for _tag, _attr, ref in _ASSET_RE.findall(text):
                ref = ref.strip()
                if ref.startswith(("data:", "javascript:", "mailto:", "#")):
                    continue
                absolute = urljoin(base, ref)
                if absolute not in assets:
                    assets.append(absolute)
            data.update(page_flags(text))
        data["title"] = title
        signals = wayback.challenge_signals(text, raw.get("status_code"), raw.get("original_headers"))
        data["challenge_page_suspected"] = bool(signals)
        if signals:
            data["challenge_signals"] = signals
        data["asset_urls"] = assets[:200]
        data["asset_url_count"] = len(assets)
        if is_html or any(t in ctype.lower() for t in ("javascript", "json", "text", "xml")):
            data["trackers"] = find_trackers(text)
            data["contacts"] = find_contacts(text)
        if is_html and not raw["truncated"]:
            fp = fingerprints.page_fingerprints(body)
            fp["shodan_queries"] = [fingerprints.shodan_query("html_hash", fp["html_hash"])]
            if "title_hash" in fp:
                fp["shodan_queries"].insert(0, fingerprints.shodan_query("title_hash", fp["title_hash"]))
            if html_hash_norm is not None:
                fp["html_hash_normalized"] = html_hash_norm
                fp["shodan_queries"].append(fingerprints.shodan_query("html_hash", html_hash_norm))
            fp["note"] = ("Shodan-style hashes of the archived body: a current Shodan host with the same "
                          "html_hash serves the same page today")
            data["fingerprints"] = fp
        if save:
            metadata = {k: data[k] for k in ("requested_timestamp", "archived_timestamp", "archived_at",
                                             "replay_url", "view_url", "status_code", "content_type",
                                             "original_headers", "redirects", "title", "body_sha256_normalized",
                                             "normalized", "cdn_rewrites") if k in data}
            for k in ("trackers", "contacts", "asset_url_count"):
                if k in data:
                    metadata[k] = data[k]
            metadata["requested_url"] = clean
            metadata["route"] = {"via": "archive.org", "touches_target": False,
                                 "tor": bool(route.get("tor_routed")), "exit_ip": route.get("exit_ip")}
            if tag:
                metadata["tag"] = str(tag)[:200]
            try:
                saved = evidence.save("wayback_snapshot", base, body, raw["sha256"], raw["truncated"], metadata)
                data["evidence"] = {"saved": True, "sha256": saved["sha256"], "body_path": saved["body_path"],
                                    "record_path": saved["record_path"],
                                    "note": "stored read-only as .bin (marked as downloaded from the internet); "
                                            "never executed"}
            except Exception as exc:
                warnings.append(f"evidence not saved: {str(exc)[:200]}")
                data["evidence"] = {"saved": False}
        else:
            data["evidence"] = {"saved": False}
        if data["evidence"].get("saved"):
            cache.put(key, "wayback:snapshot", data)
        return data, body, None

    def wayback_snapshot(self, url: str, timestamp: str, max_bytes: int = DEFAULT_FETCH_BYTES,
                         include_body: bool = False, save_evidence: bool = True, compare_to: str | None = None,
                         evidence_tag: str | None = None, fresh: bool = False, defang: bool = False,
                         ) -> dict[str, Any]:
        """One archived capture of a URL as it was captured (Wayback `id_` replay), from archive.org
        only: the site is never contacted.  The body goes to the evidence store; title, trackers,
        contacts, asset URLs and page hashes are extracted like active_fetch.  compare_to=<timestamp>
        adds a diff of the visible text against that other capture."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import wayback
            clean, problem = self._archive_url(url)
            if problem:
                return self._envelope("wayback_snapshot", url, error=problem)
            ts = wayback.clean_timestamp(timestamp)
            other = wayback.clean_timestamp(compare_to) if compare_to else None
            if not ts or (compare_to and not other):
                return self._envelope("wayback_snapshot", clean, target_type="url",
                                      error="timestamp/compare_to: YYYYMMDDhhmmss (or a prefix such as 2024 / "
                                            "20240301); the archive serves the nearest capture")
            cap = max(1024, min(int(max_bytes or DEFAULT_FETCH_BYTES), MAX_FETCH_BYTES))
            proxies, route, route_error = self._archive_route()
            if route_error:
                return self._envelope("wayback_snapshot", clean, target_type="url", error="tor_unavailable",
                                      detail=route_error, route=route, sent=False)
            warnings: list[str] = []
            data, body, cached_at = self._snapshot(clean, ts, cap, fresh, save_evidence, evidence_tag,
                                                   proxies, route, warnings)
            if data.get("error"):
                err = data["error"]
                if err == "not_archived":
                    warnings.append("the Wayback Machine has no capture of this URL (try the http/https or www "
                                    "variant, or wayback_versions to list captures)")
                elif err == "budget_exhausted":
                    warnings.append(f"wayback_archive budget exhausted ({data.get('window')})")
                entry = {"ok": False, "class": "passive-third-party", "cached_at": None, "error": err,
                         "data": {k: v for k, v in data.items() if k in ("location", "redirects", "transient")}}
                return self._envelope("wayback_snapshot", clean, target_type="url", results={"wayback": entry},
                                      warnings=warnings, route=route, error=err)
            if data["archived_timestamp"] != ts and not ts.startswith(data["archived_timestamp"]):
                warnings.append(f"nearest capture served: {data['archived_at']} (asked for {ts})")
            if data.get("original_url") and data["original_url"].rstrip("/") not in (
                    clean.rstrip("/"), f"http://{clean}".rstrip("/"), f"https://{clean}".rstrip("/")):
                warnings.append(f"the capture redirected to {data['original_url'][:200]} (archived redirect)")
            if data.get("truncated"):
                warnings.append(f"body cut at {data['body_bytes_read']} bytes (max_bytes); hashes cover that part")
            if data.get("challenge_page_suspected"):
                warnings.append("the archive saved a bot-check / WAF page, not the site's content ("
                                + "; ".join(data.get("challenge_signals") or []) + "): pick another capture")
            if data.get("obfuscated_inline_script"):
                warnings.append("obfuscated inline script: " + ", ".join(data.get("obfuscation_signals") or []))
            if data.get("status_code", 200) >= 400:
                warnings.append(f"the archived response itself was HTTP {data['status_code']}")
            text: str | None = None
            if body is not None:
                text, _enc = _decode_page(body, data.get("content_type") or "", truncated=bool(data.get("truncated")))
            if include_body:
                if body is None:
                    data["body_omitted"] = "body not in the evidence store (save_evidence=false on an earlier call)"
                elif not data.get("truncated") and len(body) <= BODY_RETURN_LIMIT:
                    data["body"] = text
                else:
                    data["body_omitted"] = f"body larger than {BODY_RETURN_LIMIT} bytes or truncated"
            if other:
                data["comparison"] = self._compare(clean, data, text, other, cap, fresh, save_evidence,
                                                   evidence_tag, proxies, route, warnings)
            when = (data.get("archived_at") or "")[:10]
            where = f"archived page ({when})"
            found = [ent._entity("url", a, "wayback", f"asset referenced by {where}",
                                 first_seen=data.get("archived_at"), last_seen=data.get("archived_at"))
                     for a in data.get("asset_urls") or [] if ent.classify(a) == "url"]
            for item in ent.identifier_entities(data.get("trackers"), data.get("contacts"), "wayback", where=where):
                item["first_seen"] = item["last_seen"] = data.get("archived_at")
                found.append(item)
            dest = urlparse(data.get("original_url") or "").hostname or ""
            asked = urlparse(clean if "://" in clean else f"http://{clean}").hostname or ""
            if dest and dest.lower() != asked.lower() and ent.classify(dest) in ("domain", "ip"):
                found.append(ent._entity(ent.classify(dest), dest, "wayback", "archived redirect destination",
                                         first_seen=data.get("archived_at"), last_seen=data.get("archived_at")))
            found = ent.dedupe(found)
            noise.tag_known_noise(found, asked)
            entry = {"ok": True, "class": "passive-third-party", "cached_at": cached_at, "error": None,
                     "data": data}
            return self._envelope("wayback_snapshot", clean, target_type="url", results={"wayback": entry},
                                  entities=found, warnings=warnings, route=route, defang=defang,
                                  cap=MAX_LIST_CAP, result_cap=MAX_LIST_CAP)
        return self._safe("wayback_snapshot", url, run)

    def _compare(self, clean: str, data: dict[str, Any], text: str | None, other: str, cap: int, fresh: bool,
                 save: bool, tag: str | None, proxies: dict[str, str] | None, route: dict[str, Any],
                 warnings: list[str]) -> dict[str, Any]:
        """Unified diff of the visible text: the other capture first (older if compare_to is earlier)."""
        odata, obody, _cached = self._snapshot(clean, other, cap, fresh, save, tag, proxies, route, warnings)
        if odata.get("error"):
            return {"other_timestamp": other, "error": odata["error"]}
        out: dict[str, Any] = {"other_timestamp": odata["archived_timestamp"], "other_archived_at": odata["archived_at"],
                               "other_challenge_page_suspected": bool(odata.get("challenge_page_suspected")),
                               "other_body_sha256": odata["body_sha256"],
                               "other_evidence": (odata.get("evidence") or {}).get("record_path"),
                               "same_body": odata["body_sha256"] == data["body_sha256"]}
        if odata.get("body_sha256_normalized") or data.get("body_sha256_normalized"):
            out["other_body_sha256_normalized"] = odata.get("body_sha256_normalized")
            out["same_body_normalized"] = (odata.get("body_sha256_normalized") or odata["body_sha256"]) == (
                data.get("body_sha256_normalized") or data["body_sha256"])
        if out["same_body"]:
            out["diff"] = ""
            out["lines_added"] = out["lines_removed"] = 0
            return out
        if obody is None or text is None:
            out["error"] = "a body is missing from the evidence store: run again with fresh=true"
            return out
        otext, _enc = _decode_page(obody, odata.get("content_type") or "", truncated=bool(odata.get("truncated")))
        a_ts, b_ts = odata["archived_timestamp"], data["archived_timestamp"]
        a_lines = _visible_lines(otext, odata.get("content_type") or "")
        b_lines = _visible_lines(text, data.get("content_type") or "")
        if a_ts > b_ts:  # always old -> new
            a_ts, b_ts, a_lines, b_lines = b_ts, a_ts, b_lines, a_lines
        diff = list(difflib.unified_diff(a_lines, b_lines, fromfile=a_ts, tofile=b_ts, lineterm="", n=2))
        out["lines_added"] = sum(1 for d in diff if d.startswith("+") and not d.startswith("+++"))
        out["lines_removed"] = sum(1 for d in diff if d.startswith("-") and not d.startswith("---"))
        out["compared"] = "visible text" if any("html" in (d.get("content_type") or "").lower()
                                                 for d in (data, odata)) else "text lines"
        joined = "\n".join(diff[:DIFF_MAX_LINES])
        if len(diff) > DIFF_MAX_LINES or len(joined) > DIFF_MAX_CHARS:
            out["diff_truncated"] = True
            warnings.append(f"diff cut to {DIFF_MAX_LINES} lines / {DIFF_MAX_CHARS} characters; the full bodies "
                            "are in the evidence store")
        out["diff"] = joined[:DIFF_MAX_CHARS]
        if odata.get("challenge_page_suspected") or data.get("challenge_page_suspected"):
            warnings.append("one side of the comparison looks like a bot-check page: the diff may show the check, "
                            "not a change on the site")
        if data.get("truncated") or odata.get("truncated"):
            warnings.append("a compared body was truncated: the diff covers the bytes read")
        return out
