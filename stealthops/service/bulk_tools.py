"""StealthService mixin: Bulk triage jobs: budget plan, background workers, status pages.

Methods move here unchanged from the old single-file service.py; the class is
assembled in stealthops/service/__init__.py.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from stealthops import budget, cache
from stealthops.enrichment.providers._shared import classify_target
from stealthops.utils import refang

from stealthops.service._common import (
    BULK_DEFAULT_PROVIDERS,
    BULK_GEO_PRIORITY,
    BULK_KEEP_JOBS,
    BULK_MAX_TARGETS,
    BULK_WORKERS,
    CALLS_PER_LOOKUP,
    MAX_LIST_CAP,
    RESULT_LIST_CAP,
    _PASSIVE_VARIANT_SCOPES,
    _fit_count,
    _utcnow,
)


# Every background job (bulk_lookup, whois_history_bulk, registration_batches, comove, vt_relations_sweep,
# censys_history_bulk)
# answers through bulk_status with its data at the top level, not under results.<provider>.data.
JOB_RESULT_SHAPE = ("job result: data at the top level (job, rows, rows_total, next_rows_offset, plan, plus the "
                    "job kind's own keys such as batches / events / clusters / shared_contact_values); "
                    "results is empty")


class BulkToolsMixin:

    # ------------------------------------------------------------ Bulk triage

    def _cached_any(self, target: str, provider: str) -> bool:
        scopes = dict.fromkeys((provider, f"{provider}:passive" if provider in _PASSIVE_VARIANT_SCOPES else provider))
        return any(cache.get(target, s) for s in scopes)

    def _bulk_plan(self, targets: list[str], providers: list[str] | str | None, fresh: bool,
                   warnings: list[str]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], list[dict]]:
        """Per target: providers that apply.  Per provider: uncached calls needed vs budget left."""
        requested = BULK_DEFAULT_PROVIDERS if providers in (None, "", []) else providers
        per_target: dict[str, dict[str, Any]] = {}
        skipped: dict[tuple[str, str], int] = {}
        notes: list[str] = []
        for t in targets:
            ttype, _ = classify_target(t)
            names, sk = self._resolve_providers(requested, ttype, notes)
            per_target[t] = {"type": ttype, "providers": names}
            for s in sk:
                skipped[(s["provider"], s["reason"])] = skipped.get((s["provider"], s["reason"]), 0) + 1
        warnings.extend(dict.fromkeys(notes))
        plan: dict[str, dict[str, Any]] = {}
        for t, info in per_target.items():
            for p in info["providers"]:
                row = plan.setdefault(p, {"targets": 0, "calls_needed": 0, "_uncached": []})
                row["targets"] += 1
                if fresh or not self._cached_any(t, p):
                    row["calls_needed"] += CALLS_PER_LOOKUP.get((p, info["type"]), 1)
                    row["_uncached"].append(t)
        if "censys" in plan:
            self._censys_budget_sync()  # the org credit balance caps the censys budget
        if "virustotal" in plan:
            self._sync_vt_budget()      # the keys' own quotas, not the 500/day default
        for p, row in plan.items():
            remaining = budget.snapshot(p).get("remaining") or {}
            left = [v for w, v in remaining.items() if w in ("day", "month")]
            row["budget_left"] = min(left) if (left and self.enforce_budgets) else None
            row["fits"] = row["budget_left"] is None or row["calls_needed"] <= row["budget_left"]
        skipped_list = [{"provider": p, "reason": r, "targets": n} for (p, r), n in sorted(skipped.items())]
        return per_target, plan, skipped_list

    @staticmethod
    def _network_of(target: str) -> str | None:
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            return None
        return str(ipaddress.ip_network(f"{addr}/{24 if addr.version == 4 else 48}", strict=False))

    def _bulk_one(self, target: str, info: dict[str, Any], fresh: bool) -> tuple[dict[str, Any], list[dict]]:
        row: dict[str, Any] = {"target": target, "type": info["type"], "network": self._network_of(target)}
        if not info["providers"]:
            row["note"] = "no selected provider applies to this target"
            return row, []
        out = self.lookup(target, providers=info["providers"], limit=MAX_LIST_CAP, fresh=fresh, summary=True)
        if out.get("error"):
            row["error"] = str(out["error"])[:200]
        verdicts: dict[str, str] = {}
        errors: dict[str, str] = {}
        results = out.get("results") or {}
        for p, entry in results.items():
            data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
            if entry.get("error"):
                errors[p] = str(entry["error"])[:120]
                continue
            verdicts[p] = str(data.get("summary") or "ok")[:200]
        # Network facts from the providers that measure them, best first: geolocation
        # (ipinfo, Shodan) before registration data (VirusTotal's country is the RIR
        # registration country), and OTX last (it returns "ASNone" for unknown ASNs).
        order = sorted(results, key=lambda p: BULK_GEO_PRIORITY.index(p) if p in BULK_GEO_PRIORITY else 50)
        for field, keys in (("asn", ("asn", "otx_asn")), ("org", ("org", "organization", "as_owner", "isp")),
                            ("country", ("country", "country_code", "otx_country_code"))):
            for p in order:
                entry = results[p]
                data = entry.get("data") if isinstance(entry.get("data"), dict) and not entry.get("error") else {}
                value = next((data[k] for k in keys if data.get(k) not in (None, "", [])), None)
                if value is None or isinstance(value, (dict, list)):
                    continue
                if field == "asn":
                    m = re.match(r"(?i)^\s*(?:AS)?(\d{1,10})\b", str(value))
                    if not m:
                        continue  # "ASNone", names without a number
                    value = f"AS{m.group(1)}"
                row[field] = value
                row[f"{field}_source"] = p
                break
        row["verdicts"] = verdicts
        if errors:
            row["errors"] = errors
        entities = out.get("entities") or []
        firsts = [str(e["first_seen"]) for e in entities if e.get("first_seen")]
        lasts = [str(e["last_seen"]) for e in entities if e.get("last_seen")]
        if firsts:
            row["first_seen"] = min(firsts)
        if lasts:
            row["last_seen"] = max(lasts)
        counts: dict[str, int] = {}
        for e in entities:
            counts[e["type"]] = counts.get(e["type"], 0) + 1
        row["entity_counts"] = counts
        flags = [k for k, v in (out.get("noise") or {}).items() if v is True]
        if flags:
            row["noise"] = flags
        cached = [e.get("cached_at") for e in (out.get("results") or {}).values()]
        row["from_cache"] = bool(cached) and all(cached)
        return row, entities

    @staticmethod
    def _merge_bulk_entities(merged: dict[tuple[str, str], dict[str, Any]], target: str,
                             entities: list[dict[str, Any]]) -> None:
        for e in entities:
            key = (e["type"], e["value"])
            m = merged.get(key)
            if m is None:
                m = merged[key] = {"type": e["type"], "value": e["value"], "sources": [], "targets": [],
                                   "first_seen": None, "last_seen": None}
                if e.get("link"):
                    m["link"] = e["link"]
            if e.get("source") and e["source"] not in m["sources"]:
                m["sources"].append(e["source"])
            if target not in m["targets"]:
                m["targets"].append(target)
            if e.get("first_seen") and (not m["first_seen"] or str(e["first_seen"]) < m["first_seen"]):
                m["first_seen"] = str(e["first_seen"])
            if e.get("last_seen") and (not m["last_seen"] or str(e["last_seen"]) > m["last_seen"]):
                m["last_seen"] = str(e["last_seen"])
            if e.get("noise"):
                m["noise"] = e["noise"]
                if e.get("noise_reason"):
                    m["noise_reason"] = e["noise_reason"]

    def bulk_lookup(self, targets: list[str] | str, providers: list[str] | str | None = None,
                    on_budget: str = "refuse", wait_seconds: float = 20.0, fresh: bool = False) -> dict[str, Any]:
        """Triage many targets with the same providers (passive only).  The budget is planned up front;
        the run is a background job polled with bulk_status."""
        def run() -> dict[str, Any]:
            self._refresh_keys()
            raw = targets.replace(",", "\n").splitlines() if isinstance(targets, str) else list(targets or [])
            clean = list(dict.fromkeys(refang(str(t).strip()) for t in raw if str(t).strip()))
            if not clean:
                return self._envelope("bulk_lookup", None, error="no targets")
            if len(clean) > BULK_MAX_TARGETS:
                return self._envelope("bulk_lookup", None, error=f"at most {BULK_MAX_TARGETS} targets per job "
                                      f"(got {len(clean)}): split the list")
            mode = str(on_budget or "refuse").lower()
            if mode not in ("refuse", "trim"):
                return self._envelope("bulk_lookup", None, error="on_budget must be 'refuse' or 'trim'")
            warnings: list[str] = []
            if len(raw) != len(clean):
                warnings.append(f"{len(raw) - len(clean)} duplicate or empty targets dropped")
            per_target, plan, skipped = self._bulk_plan(clean, providers, fresh, warnings)
            over = {p: row for p, row in plan.items() if not row["fits"]}
            trimmed: dict[str, int] = {}
            if over and mode == "refuse":
                public = {p: {k: v for k, v in row.items() if not k.startswith("_")} for p, row in plan.items()}
                return self._envelope(
                    "bulk_lookup", None, error="budget_insufficient", plan=public, skipped=skipped,
                    warnings=warnings + [f"{p}: needs {r['calls_needed']} uncached calls, {r['budget_left']} left in "
                                         "budget" for p, r in over.items()]
                    + ["nothing was run: drop those providers, shorten the list, or pass on_budget='trim' to run "
                       "them only on as many uncached targets as the budget allows (cached results are free)"],
                    quota={p: budget.snapshot(p) for p in over})
            for p, row in over.items():
                allowed = set(row["_uncached"][:row["budget_left"]])
                for t in row["_uncached"]:
                    if t not in allowed:
                        per_target[t]["providers"] = [x for x in per_target[t]["providers"] if x != p]
                        per_target[t].setdefault("trimmed", []).append(p)
                trimmed[p] = len(row["_uncached"]) - len(allowed)
                warnings.append(f"{p}: budget allows {row['budget_left']} of {row['calls_needed']} uncached calls; "
                                f"skipped on {trimmed[p]} targets (listed per row as trimmed)")
            job_id = uuid.uuid4().hex[:12]
            job: dict[str, Any] = {
                "id": job_id, "status": "running", "total": len(clean), "done": 0, "started": time.monotonic(),
                "started_at": _utcnow(), "finished_at": None, "rows": {}, "entities": {}, "order": clean,
                "plan": {p: {k: v for k, v in row.items() if not k.startswith("_")} for p, row in plan.items()},
                "skipped": skipped, "warnings": warnings, "trimmed": trimmed, "lock": threading.Lock(),
            }
            with self._bulk_lock:
                for old in [k for k, j in self._bulk_jobs.items() if j["status"] == "done"][:-BULK_KEEP_JOBS]:
                    self._bulk_jobs.pop(old, None)
                self._bulk_jobs[job_id] = job

            def worker() -> None:
                def one(t: str) -> None:
                    try:
                        row, found = self._bulk_one(t, per_target[t], fresh)
                    except Exception as exc:  # one bad target never sinks the job
                        row, found = {"target": t, "type": per_target[t]["type"], "error": type(exc).__name__}, []
                    if per_target[t].get("trimmed"):
                        row["trimmed"] = per_target[t]["trimmed"]
                    with job["lock"]:
                        job["rows"][t] = row
                        self._merge_bulk_entities(job["entities"], t, found)
                        per_row = job.setdefault("row_entities", {})[t] = {}
                        for e in found:
                            r = per_row.setdefault((e["type"], e["value"]),
                                                   {"type": e["type"], "value": e["value"], "sources": []})
                            if e.get("source") and e["source"] not in r["sources"]:
                                r["sources"].append(e["source"])
                        job["done"] += 1
                with ThreadPoolExecutor(max_workers=BULK_WORKERS) as pool:
                    list(pool.map(one, clean))
                with job["lock"]:
                    job["status"] = "done"
                    job["finished_at"] = _utcnow()

            thread = threading.Thread(target=worker, name=f"bulk-{job_id}", daemon=True)
            thread.start()
            thread.join(max(0.0, min(float(wait_seconds or 0), 120.0)))
            return self.bulk_status(job_id, _tool="bulk_lookup")
        return self._safe("bulk_lookup", None, run)

    def bulk_status(self, job_id: str, offset: int = 0, limit: int = 50, _tool: str = "bulk_status") -> dict[str, Any]:
        """Progress and results of a bulk job: rows in target order (paged), networks shared by several
        targets, and entities ranked by how many targets they connect."""
        job = self._bulk_jobs.get(str(job_id or "").strip())
        if not job:
            return self._envelope(_tool, job_id, error="unknown job id (jobs live in this server process only)")
        with job["lock"]:
            done = job["status"] == "done"
            rows = [job["rows"][t] for t in job["order"] if t in job["rows"]]
            merged = [dict(m, targets=list(m["targets"])) for m in job["entities"].values()]
            if self.max_result_bytes is None:  # library: each row lists its own entities
                row_ents = job.get("row_entities") or {}
                rows = [dict(r, entities=list((row_ents.get(r["target"]) or {}).values())) for r in rows]
            progress = {"id": job["id"], "status": job["status"], "total": job["total"], "done": job["done"],
                        "started_at": job["started_at"], "finished_at": job["finished_at"],
                        "elapsed_seconds": round(time.monotonic() - job["started"], 1)}
        targets = set(job["order"])
        for m in merged:
            m["target_count"] = len(m["targets"])
            if self.max_result_bytes is not None:  # library mode keeps every target
                m["targets"] = m["targets"][:10]
        merged = [m for m in merged if m["value"] not in targets or m["target_count"] > 1]
        merged.sort(key=lambda m: (bool(m.get("noise")), -m["target_count"], m["type"], m["value"]))
        networks: dict[str, list[str]] = {}
        for r in rows:
            if r.get("network"):
                networks.setdefault(r["network"], []).append(r["target"])
        clusters = sorted(({"network": n, "count": len(ts), "targets": ts[:20]} for n, ts in networks.items()
                           if len(ts) > 1), key=lambda c: -c["count"])
        off = max(0, int(offset or 0))
        lim = max(1, min(int(limit or 50), 200))
        page = rows[off:off + lim]
        warnings = list(job["warnings"])
        if self.max_result_bytes is not None and page:
            keep = _fit_count(page, self.max_result_bytes // 2)
            if keep < len(page):  # fewer whole rows, with an offset that reaches the rest
                keep = min(keep, RESULT_LIST_CAP)
                page, lim = page[:keep], keep
                warnings.append(f"rows page cut to {keep} to fit the result size: continue with "
                                f"offset={off + keep}")
        if not done:
            warnings.append(f"job still running ({progress['done']}/{progress['total']}): call bulk_status"
                            f"(job_id=\"{job['id']}\") again; rows so far are included")
        failed: dict[str, list[str]] = {}
        for r in rows:
            for p, err in (r.get("errors") or {}).items():
                failed.setdefault(p, []).append(err)
        for p, errs in sorted(failed.items()):
            warnings.append(f"{p} failed on {len(errs)} of {len(rows)} targets (first: {errs[0]}); the budget plan "
                            "can't see provider-side caps, so re-run later or drop it")
        shared = sum(1 for m in merged if m["target_count"] > 1 and not m.get("noise") and m["type"] != "asn")
        if shared:
            warnings.append(f"{shared} entities are shared by more than one target (listed first): check noise "
                            "tags and the shared-infrastructure caveat before treating them as links")
        kind_extra: dict[str, Any] = {}
        if job.get("kind") == "vt_sweep":
            from stealthops.service.vt_sweep_tools import sweep_extras
            with job["lock"]:
                kind_extra = sweep_extras(job)
            if kind_extra["new_item_count"]:
                warnings.append(f"{kind_extra['new_item_count']} item(s) new since the last sweep (new_items; also "
                                "the entities)")
        if job.get("kind") == "registration_batches":
            from stealthops.service.batch_tools import batch_extras
            page = [dict(r) for r in page]
            with job["lock"]:
                kind_extra = batch_extras(job, page) if done else {"note": "grades appear when the job is done"}
            if kind_extra.get("batches"):
                warnings.append(f"{len(kind_extra['batches'])} registration batch(es) found (batches): leads, check "
                                "pair_small and the grade_note before treating them as one actor")
            if kind_extra.get("re_registered"):
                warnings.append(f"{len(kind_extra['re_registered'])} domain(s) were re-registered (re_registered): their "
                                "creation date is the new registration's, older history belongs to another owner")
            if kind_extra.get("ns_from_passive_dns"):
                warnings.append(f"{len(kind_extra['ns_from_passive_dns'])} domain(s) had no name servers in the "
                                "VirusTotal WHOIS history (common for ccTLDs): NS pair taken from passive DNS "
                                "(ns_from_passive_dns); without a creation date they grade on DNS timing only")
            if kind_extra.get("no_name_servers"):
                warnings.append(f"{len(kind_extra['no_name_servers'])} domain(s) have no NS pair from any source "
                                "(no_name_servers): graded none")
        if job.get("kind") == "censys_history_bulk":
            from stealthops.service.censys_bulk_tools import censys_bulk_extras
            page = [dict(r) for r in page]
            with job["lock"]:
                kind_extra = censys_bulk_extras(job, page) if done else {"note": "events appear when the job is done"}
            counts = kind_extra.get("event_counts") or {}
            if counts.get("coordinated"):
                warnings.append(f"{counts['coordinated']} co-change event(s): IPs whose service changed to the same new "
                                f"value within {kind_extra['window_hours']} h with no control alongside (events); a "
                                "lead to one operator, see method_note")
            if kind_extra.get("rerun_ips"):
                warnings.append(f"Censys history failed for {len(kind_extra['rerun_ips'])} IP(s) (rerun_ips)")
        if job.get("kind") == "comove":
            from stealthops.service.comove_tools import comove_extras
            page = [dict(r) for r in page]
            with job["lock"]:
                kind_extra = comove_extras(job, page) if done else {"note": "events appear when the job is done"}
            counts = kind_extra.get("event_counts") or {}
            if counts.get("coordinated"):
                warnings.append(f"{counts['coordinated']} coordinated move(s) (events): names first seen on the same "
                                f"new IP within {kind_extra['window_hours']} h with no control alongside; a lead, "
                                "read method_note before calling it one account")
            if counts.get("weak"):
                warnings.append(f"{counts['weak']} weak event(s): controls moved too, or the IP is CDN / shared-"
                                "platform space (why_weak)")
        if job.get("kind") == "whois_history":
            from stealthops.service.whois_history_tools import PIVOT_NOTE, bulk_extras
            page = [dict(r) for r in page]
            kind_extra = bulk_extras(rows, page)
            kind_extra["pivot_note"] = PIVOT_NOTE
            if kind_extra["shared_contact_values"]:
                warnings.append(f"{len(kind_extra['shared_contact_values'])} registrant values appear on more than "
                                "one domain (shared_contact_values): leads, not proof (see pivot_note)")
            if kind_extra["privacy_shared_values"]:
                warnings.append(f"{len(kind_extra['privacy_shared_values'])} shared values are known privacy-service "
                                "hashes (privacy_shared_values): noise, not links")
            if any(e.get("possible_privacy") for e in kind_extra["shared_email_domains"]):
                warnings.append("registrant e-mail domains shared by many domains (shared_email_domains) may be a "
                                "privacy / forwarding service: check before treating their hashes as one owner")
            deeper = sum(1 for r in rows if r.get("more_history"))
            if deeper:
                warnings.append(f"{deeper} domains have older snapshots than were fetched (more_history): their "
                                "registrar_at_creation may be later than creation; run whois_history on them with "
                                "max_pages=N")
        return self._envelope(
            _tool, job["id"], target_type="bulk", results={}, entities=merged if off == 0 else [],
            cap=MAX_LIST_CAP, warnings=warnings, job=progress, rows=page, rows_total=len(rows),
            next_rows_offset=off + lim if off + lim < len(rows) or not done else None, networks=clusters,
            plan=job["plan"], skipped=job["skipped"], trimmed=job["trimmed"],
            quota={p: budget.snapshot(p) for p in job["plan"]}, result_shape=JOB_RESULT_SHAPE, **kind_extra)
