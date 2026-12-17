"""whois_history / whois_history_bulk: dated WHOIS snapshots (mixed into StealthService).

Source today: VirusTotal's historical_whois (public API, one call per page of ≤40 snapshots, shared
VirusTotal budget).  The output shape comes from stealthops.whois_history, which is provider-neutral,
so a DomainTools source can feed the same tools later.

VirusTotal hashes contact values (keyed, not recomputable) and keeps e-mail domains.  Equal hashes on
two domains are a lead; hashes of redaction placeholders and of privacy services are shared by
everyone and are flagged (redacted_fields / privacy_value) so they are never used as links.
"""

from __future__ import annotations

import threading
import time
import uuid
from typing import Any

from stealthops import budget, cache, entities as ent, noise, pivots, whois_history as wh
from stealthops.utils import refang

from stealthops.service._common import (
    BULK_KEEP_JOBS,
    BULK_MAX_TARGETS,
    MAX_LIST_CAP,
    _VT_BUDGET_HINT,
    _host,
    _iso,
    _utcnow,
)
from stealthops.service.registration import privacy_service_name

WHOIS_HISTORY_SCOPE = "vt:whois_history"
WHOIS_HISTORY_TTL = 86400
MAX_PAGES = 10
BULK_MAX_PAGES = 3
PIVOT_NOTE = ("VirusTotal replaces contact values with a keyed hash: an equal hash on two domains is a lead "
              "(same input text), not proof of one owner. Values marked privacy_value belong to a privacy "
              "service and weak_pivot values (state, city, country ...) are shared by many; redaction "
              "placeholders are dropped into redacted_fields.")
_GUI = "https://www.virustotal.com/gui/domain/{}/details"


def _registrable(host: str) -> tuple[str, str | None]:
    """(registrable domain, warning) for a host name."""
    from stealthops import psl
    info = psl.analyze(host)
    reg = (info.private_registrable if info.registry_zone else info.icann_registrable) or host
    warning = None
    if reg != host:
        warning = f"WHOIS is kept per registered domain: showing {reg} (asked for {host})"
    if info.private_suffix and not info.registry_zone:
        warning = (f"{host} is on the shared platform {info.private_suffix}: its WHOIS history is the "
                   f"platform's ({reg}), not the customer's")
    return reg, warning


_ROW_FIELDS = ("organization", "name", "email", "country")


def _slim(item: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in item.items() if k in ("value", "vt_hashed", "email_domain", "privacy_value")}


def _compact(snap: dict[str, Any], all_contacts: bool) -> dict[str, Any]:
    """One snapshot row.  Default: the fields that change (registrar, dates, NS, registrant org/name/
    email/country), so a 40-record page fits one result; all_contacts adds every role, status, DNSSEC."""
    row = {k: snap.get(k) for k in ("seen", "view", "registrar", "iana_id", "created", "expires",
                                    "name_servers", "registrant_email_domain")}
    if snap.get("creation_dates"):
        row["creation_dates"] = snap["creation_dates"]
    contacts = snap.get("contacts") or {}
    if all_contacts:
        row.update({k: snap.get(k) for k in ("updated", "status", "dnssec", "registrar_variants", "record_id")})
        row["contacts"] = contacts
        row["redacted_fields"] = snap.get("redacted_fields") or {}
        row["privacy"] = snap.get("privacy")
    else:
        reg = contacts.get("registrant") or {}
        row["registrant"] = {f: _slim(reg[f]) for f in _ROW_FIELDS if f in reg}
        row["privacy_service"] = (snap.get("privacy") or {}).get("service")
    return {k: v for k, v in row.items() if v not in (None, [], {})} | {"seen": snap.get("seen")}


class WhoisHistoryMixin:

    def _whois_history_pages(self, domain: str, limit: int, cursor: str | None, max_pages: int, fresh: bool,
                             ) -> dict[str, Any]:
        """Fetch up to max_pages pages (cached per page).  {snapshots, total, empty_records, next_cursor,
        calls, cached_pages, error}"""
        from stealthops.enrichment.providers import virustotal as vt
        out: dict[str, Any] = {"snapshots": [], "total": None, "empty_records": 0, "next_cursor": cursor,
                               "pages": 0, "cached_pages": 0, "error": None, "cached_at": None}
        page_cursor = cursor
        for _ in range(max_pages):
            key = f"{domain}\x1f{limit}\x1f{(page_cursor or '').encode().hex()}"
            hit = None if fresh else cache.get(key, WHOIS_HISTORY_SCOPE, ttl=WHOIS_HISTORY_TTL)
            if hit:
                payload, fetched = hit
                out["cached_pages"] += 1
                out["cached_at"] = out["cached_at"] or _iso(fetched)
            else:
                payload = self._vt_call(lambda key, c=page_cursor: vt.historical_whois(
                    domain, key, limit, c, privacy_service_name))
                if not payload.get("error"):
                    cache.put(key, WHOIS_HISTORY_SCOPE, payload)
            if payload.get("error"):
                out["error"] = payload["error"]
                out["error_window"] = payload.get("window")
                break
            out["pages"] += 1
            out["snapshots"].extend(payload.get("snapshots") or [])
            out["empty_records"] += int(payload.get("empty_records") or 0)
            out["total"] = payload.get("total") if payload.get("total") is not None else out["total"]
            page_cursor = payload.get("next_cursor")
            out["next_cursor"] = page_cursor
            if not page_cursor:
                break
        if out["cached_pages"] < out["pages"]:
            out["cached_at"] = None  # at least one page is fresh
        return out

    def _whois_entities(self, domain: str, periods: list[dict[str, Any]]) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        link = _GUI.format(domain)
        for p in periods:
            span = f"{p['from']}..{p['to']}"
            if p.get("registrar"):
                found.append(ent._entity("registrar", str(p["registrar"]), "virustotal",
                                         f"registered at ({span})", first_seen=p["from"], last_seen=p["to"],
                                         link=link))
            for host in p.get("name_servers") or []:
                item = ent._entity("domain", host, "virustotal", f"delegated to ({span}, WHOIS)",
                                   first_seen=p["from"], last_seen=p["to"], link=link)
                shared = pivots.shared_host_warning("ns", host)
                if shared:
                    item["noise"] = "shared_nameserver"
                    item["noise_reason"] = shared
                found.append(item)
            for dom in p.get("registrant_email_domains") or []:
                if dom == domain or privacy_service_name(dom) or ent.classify(dom) != "domain":
                    continue
                found.append(ent._entity("domain", dom, "virustotal", f"registrant email domain ({span})",
                                         first_seen=p["from"], last_seen=p["to"], link=link))
        return found

    def _whois_history_view(self, domain: str, limit: int, cursor: str | None, max_pages: int, fresh: bool,
                            ) -> dict[str, Any]:
        """Fetched pages + summary + entities (shared by the single tool and the bulk job)."""
        fetched = self._whois_history_pages(domain, limit, cursor, max_pages, fresh)
        snaps = fetched["snapshots"]
        built = wh.summarize(snaps)
        fetched.update(built)
        fetched["contact_pivots"] = wh.contact_pivots(snaps)
        fetched["entities"] = self._whois_entities(domain, built["periods"])
        return fetched

    def whois_history(self, domain: str, limit: int = 40, cursor: str | None = None, max_pages: int = 1,
                      all_contacts: bool = False, include_snapshots: bool = True, fresh: bool = False,
                      defang: bool = False) -> dict[str, Any]:
        """Dated WHOIS snapshots of a registered domain (VirusTotal historical WHOIS), collapsed into
        periods (registrar, creation date, name servers) with the changes between them: registrar
        transfers, re-registrations, name-server and registrant-contact changes."""
        def run() -> dict[str, Any]:
            self._refresh_keys()
            host = _host(refang(str(domain or "").strip()))
            if ent.classify(host) != "domain":
                return self._envelope("whois_history", str(domain)[:200], error="whois_history needs a domain name")
            reg, scope_warning = _registrable(host)
            reason = self._skip_reason("virustotal", "domain")
            if reason:
                return self._envelope("whois_history", reg, target_type="domain", error=reason)
            size = max(1, min(int(limit or 40), 40))
            pages = max(1, min(int(max_pages or 1), MAX_PAGES))
            view = self._whois_history_view(reg, size, cursor, pages, fresh)
            warnings: list[str] = [scope_warning] if scope_warning else []
            error = view.get("error")
            if error:
                warnings.append(f"virustotal: {error}")
                if str(error).startswith("budget_exhausted"):
                    warnings.append(_VT_BUDGET_HINT)
            summary = view["summary"]
            if not error and not view["snapshots"]:
                warnings.append("VirusTotal has no WHOIS history for this domain (new, unregistered, or never "
                                "looked up there)")
            if view.get("next_cursor"):
                warnings.append(f"{view.get('total')} snapshots in total, newest first: older ones are on the next "
                                f"page (cursor={view['next_cursor']!r}, or max_pages=N). registrar_at_creation "
                                "and the earliest period only cover what was fetched")
            at_creation = summary.get("registrar_at_creation") or {}
            if at_creation.get("note") and not view.get("next_cursor"):
                warnings.append(at_creation["note"])
            if summary.get("re_registered"):
                warnings.append("the creation date moved later: the domain was dropped and registered again, "
                                "so earlier periods belong to a previous owner")
            if any(c["type"] == "creation_date_changed" for c in view["changes"]):
                warnings.append("a record shows a different (earlier) creation date: source disagreement or "
                                "correction, not a re-registration")
            if summary.get("privacy_services"):
                warnings.append("privacy service in use (" + ", ".join(summary["privacy_services"]) + "): its "
                                "hashed values and e-mail domain are shared by all its customers")
            data: dict[str, Any] = {
                "source": "virustotal",
                "domain": reg,
                "summary": summary,
                "periods": view["periods"],
                "changes": view["changes"],
                "contact_pivots": view["contact_pivots"],
                "pivot_note": PIVOT_NOTE,
                "total": view.get("total"),
                "returned": len(view["snapshots"]),
                "empty_records": view["empty_records"],
                "pages_fetched": view["pages"],
                "link": _GUI.format(reg),
            }
            if include_snapshots:
                data["snapshots"] = [_compact(s, all_contacts) for s in
                                     sorted(view["snapshots"], key=lambda s: s.get("seen") or "", reverse=True)]
            entry = {"ok": not error or bool(view["snapshots"]), "class": "passive-third-party",
                     "cached_at": view.get("cached_at"), "data": data, "error": error}
            entities = noise.tag_entities(ent.dedupe(view["entities"], exclude=[reg]), reg, {})
            extra: dict[str, Any] = {}
            if view.get("next_cursor"):
                extra["next_cursor"] = view["next_cursor"]
            return self._envelope("whois_history", reg, target_type="domain", results={"virustotal": entry},
                                  entities=entities, warnings=warnings, defang=defang,
                                  error=error if not view["snapshots"] and error else None,
                                  quota={"virustotal": budget.snapshot("virustotal")}, cap=MAX_LIST_CAP,
                                  result_cap=MAX_LIST_CAP * MAX_PAGES, **extra)
        return self._safe("whois_history", domain, run)

    # ------------------------------------------------------------------ bulk

    def whois_history_bulk(self, domains: list[str] | str, on_budget: str = "refuse", max_pages: int = 1,
                           wait_seconds: float = 20.0, fresh: bool = False) -> dict[str, Any]:
        """WHOIS history for many domains as a background job (poll with bulk_status): one row per
        domain with the registrar at creation, current registrar, transfers, re-registration, privacy
        service and registrant pivot values; values shared by several domains are listed in
        shared_contact_values.  The VirusTotal budget is planned up front (1 call per page)."""
        def run() -> dict[str, Any]:
            self._refresh_keys()
            raw = domains.replace(",", "\n").splitlines() if isinstance(domains, str) else list(domains or [])
            asked = [_host(refang(str(d).strip())) for d in raw if str(d).strip()]
            warnings: list[str] = []
            regs: list[str] = []
            for host in asked:
                if ent.classify(host) != "domain":
                    warnings.append(f"not a domain, skipped: {host[:80]}")
                    continue
                reg, _ = _registrable(host)
                if reg != host:
                    warnings.append(f"{host} -> {reg} (WHOIS is per registered domain)")
                regs.append(reg)
            clean = list(dict.fromkeys(regs))
            if not clean:
                return self._envelope("whois_history_bulk", None, error="no domains")
            if len(clean) > BULK_MAX_TARGETS:
                return self._envelope("whois_history_bulk", None, error=f"at most {BULK_MAX_TARGETS} domains per "
                                      f"job (got {len(clean)}): split the list")
            mode = str(on_budget or "refuse").lower()
            if mode not in ("refuse", "trim"):
                return self._envelope("whois_history_bulk", None, error="on_budget must be 'refuse' or 'trim'")
            reason = self._skip_reason("virustotal", "domain")
            if reason:
                return self._envelope("whois_history_bulk", None, error=reason)
            pages = max(1, min(int(max_pages or 1), BULK_MAX_PAGES))
            if len(asked) != len(clean):
                warnings.append(f"{len(asked) - len(clean)} duplicate, non-domain or empty entries dropped")
            uncached = [d for d in clean if fresh or not cache.get(f"{d}\x1f40\x1f", WHOIS_HISTORY_SCOPE,
                                                                   ttl=WHOIS_HISTORY_TTL)]
            limits = budget.limits_for("virustotal") if self.enforce_budgets else {}
            remaining = (budget.snapshot("virustotal").get("remaining") or {}) if self.enforce_budgets else {}
            left = [v for w, v in remaining.items() if w in ("day", "month")]
            budget_left = min(left) if left else None
            needed = len(uncached)  # first pages; later pages only where a domain has more history
            per_minute = limits.get("minute")
            plan = {"virustotal": {"targets": len(clean), "calls_needed": needed,
                                   "calls_needed_max": needed * pages, "budget_left": budget_left,
                                   "fits": budget_left is None or needed <= budget_left,
                                   "estimated_minutes": round(needed * pages / per_minute, 1) if per_minute else None}}
            row_plan = plan["virustotal"]
            skip: set[str] = set()
            trimmed: dict[str, int] = {}
            if not row_plan["fits"]:
                if mode == "refuse":
                    return self._envelope(
                        "whois_history_bulk", None, error="budget_insufficient", plan=plan,
                        warnings=warnings + [f"virustotal: needs {needed} uncached calls, {budget_left} left in "
                                             "budget; nothing was run: shorten the list or pass on_budget='trim' "
                                             "(cached domains are free)"],
                        quota={"virustotal": budget.snapshot("virustotal")})
                skip = set(uncached[budget_left or 0:])
                trimmed["virustotal"] = len(skip)
                warnings.append(f"virustotal: budget allows {budget_left} of {needed} uncached domains; "
                                f"{len(skip)} skipped (rows marked trimmed)")
            if per_minute and needed > per_minute:
                warnings.append(f"VirusTotal allows {per_minute} calls a minute on this key: about "
                                f"{row_plan['estimated_minutes']} minutes for {needed} uncached domains")
            job_id = uuid.uuid4().hex[:12]
            job: dict[str, Any] = {
                "id": job_id, "kind": "whois_history", "status": "running", "total": len(clean), "done": 0,
                "started": time.monotonic(), "started_at": _utcnow(), "finished_at": None, "rows": {},
                "entities": {}, "order": clean, "plan": plan, "skipped": [], "warnings": warnings,
                "trimmed": trimmed, "lock": threading.Lock(),
            }
            with self._bulk_lock:
                for old in [k for k, j in self._bulk_jobs.items() if j["status"] == "done"][:-BULK_KEEP_JOBS]:
                    self._bulk_jobs.pop(old, None)
                self._bulk_jobs[job_id] = job

            def worker() -> None:
                for d in clean:
                    if d in skip:
                        row: dict[str, Any] = {"target": d, "type": "domain", "trimmed": ["virustotal"]}
                        found: list[dict[str, Any]] = []
                    else:
                        try:
                            row, found = self._whois_bulk_row(d, pages, fresh)
                        except Exception as exc:  # one bad domain never sinks the job
                            row, found = {"target": d, "type": "domain", "errors": {"virustotal": type(exc).__name__}}, []
                    with job["lock"]:
                        job["rows"][d] = row
                        self._merge_bulk_entities(job["entities"], d, found)
                        per_row = job.setdefault("row_entities", {})[d] = {}
                        for e in found:
                            per_row.setdefault((e["type"], e["value"]),
                                               {"type": e["type"], "value": e["value"], "sources": ["virustotal"]})
                        job["done"] += 1
                with job["lock"]:
                    job["status"] = "done"
                    job["finished_at"] = _utcnow()

            thread = threading.Thread(target=worker, name=f"whois-bulk-{job_id}", daemon=True)
            thread.start()
            thread.join(max(0.0, min(float(wait_seconds or 0), 120.0)))
            return self.bulk_status(job_id, _tool="whois_history_bulk")
        return self._safe("whois_history_bulk", None, run)

    def _whois_bulk_row(self, domain: str, pages: int, fresh: bool) -> tuple[dict[str, Any], list[dict]]:
        view: dict[str, Any] = {}
        for _attempt in range(4):  # a 4/min key: wait out the minute window instead of failing the row
            if self.enforce_budgets:
                budget.wait_for_minute("virustotal", 65.0)
            view = self._whois_history_view(domain, 40, None, pages, fresh)
            if not (str(view.get("error") or "").startswith("budget_exhausted")
                    and view.get("error_window") == "minute"):
                break
        summary = view.get("summary") or {}
        at_creation = summary.get("registrar_at_creation") or {}
        emails = sorted({d for p in view.get("periods") or [] for d in p.get("registrant_email_domains") or []})
        row: dict[str, Any] = {
            "target": domain, "type": "domain",
            "snapshots": summary.get("snapshots", 0),
            "first_seen": summary.get("first_seen"), "last_seen": summary.get("last_seen"),
            "created": summary.get("created"),
            "registrar_at_creation": at_creation.get("registrar"),
            "first_snapshot_days_after_creation": at_creation.get("days_after_creation"),
            "current_registrar": summary.get("current_registrar"),
            "registrar_transfers": summary.get("registrar_transfers"),
            "re_registered": summary.get("re_registered"),
            "privacy_services": summary.get("privacy_services") or [],
            "name_servers_now": summary.get("current_name_servers") or [],
            "registrant_email_domains": emails,
            "contact_pivots": [{"field": p["field"], "value": p["value"]} for p in view.get("contact_pivots") or []],
            "more_history": bool(view.get("next_cursor")),
            "from_cache": bool(view.get("pages")) and view.get("cached_pages") == view.get("pages"),
        }
        if view.get("error"):
            row["errors"] = {"virustotal": str(view["error"])[:120]}
        if not summary.get("snapshots") and not view.get("error"):
            row["note"] = "no WHOIS history at VirusTotal"
        entities = noise.tag_entities(ent.dedupe(view.get("entities") or [], exclude=[domain]), domain, {})
        return {k: v for k, v in row.items() if v not in (None, [], {}) or k in ("snapshots",)}, entities


def shared_contact_values(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Registrant pivot values (hashes or plain text) found on more than one domain of a bulk job."""
    seen: dict[tuple[str, str], list[str]] = {}
    for r in rows:
        for p in r.get("contact_pivots") or []:
            targets = seen.setdefault((p["field"], p["value"]), [])
            if r["target"] not in targets:
                targets.append(r["target"])
    out = [{"field": f, "value": v, "domain_count": len(ts), "domains": ts[:50]}
           for (f, v), ts in seen.items() if len(ts) > 1]
    return sorted(out, key=lambda x: (-x["domain_count"], x["field"], x["value"]))
