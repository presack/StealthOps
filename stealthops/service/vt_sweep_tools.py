"""Incremental VirusTotal relationship sweeps (vt_relations_sweep).

A relationship such as a kit file's itw_urls can hold thousands of items over 100+ pages, and VT
returns them in no date order (checked live 2026-12-19: neither first/last submission nor last
analysis sorts the pages), so "stop at the first known item" would miss new ones.  What is cheap:
the first page reports the relationship's total.  A sweep therefore

1. fetches page 1 (1 call) and compares the total with the stored list, and any page-1 item that
   isn't stored;
2. stops there when nothing changed (the common case: 1 call instead of ~100);
3. otherwise pages through the whole relationship, stores the full list on disk and reports only
   what is new (and, after a complete sweep, what dropped out).

The stored lists live in <keys dir>/relations/ (STEALTHOPS_RELATIONS_DIR overrides), not in the
24 h cache, so a weekly or monthly cycle still knows what it saw.  An item added while another drops
out leaves the total unchanged: force=True sweeps everything (run it now and then).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from stealthops import budget, entities as ent
from stealthops.utils import refang
from stealthops.service._common import BULK_KEEP_JOBS, _VT_BUDGET_HINT, _utcnow

SWEEP_MAX_TARGETS = 50
SWEEP_MAX_PAGES = 250          # 10,000 items at 40 a page
PAGE_SIZE = 40
SECONDS_PER_CALL = 1.3         # measured: 100 relation pages in ~127 s on a key without a minute limit
_store_lock = threading.Lock()


def _root() -> Path:
    override = os.environ.get("STEALTHOPS_RELATIONS_DIR")
    if override:
        return Path(override)
    from stealthops import keystore
    return keystore._keys_dir() / "relations"


def _path(kind_target: str, relationship: str) -> Path:
    name = hashlib.sha256(f"{kind_target}\x00{relationship}".encode()).hexdigest()[:32]
    return _root() / f"{name}.json"


def _load(kind_target: str, relationship: str) -> dict[str, Any] | None:
    try:
        data = json.loads(_path(kind_target, relationship).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("items"), dict) else None


def _save(kind_target: str, relationship: str, data: dict[str, Any]) -> None:
    path = _path(kind_target, relationship)
    with _store_lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(path)


def item_key(item: dict[str, Any]) -> str | None:
    """Stable identity of a relationship item (URL, file sha256, domain, IP, or VT id)."""
    for field in ("url", "sha256", "domain", "ip", "id"):
        if item.get(field):
            return str(item[field])
    return None


def _compact(item: dict[str, Any]) -> dict[str, Any]:
    keep = ("type", "url", "sha256", "domain", "ip", "name", "threat_label", "detections", "malicious",
            "first_submission", "last_analysis", "link")
    return {k: item[k] for k in keep if item.get(k) not in (None, "", [])}


def _entity(item: dict[str, Any], relation: str, target: str) -> dict[str, Any] | None:
    value = item.get("url") or item.get("sha256") or item.get("domain") or item.get("ip")
    etype = ent.classify(str(value or ""))
    if not etype:
        return None
    return ent._entity(etype, str(value), "virustotal", f"{relation} ({target}; new since the last sweep)",
                       first_seen=item.get("first_submission"), link=item.get("link"))


_ROW_ORDER = ("target", "status", "new", "total", "previous_total", "calls_made", "no_longer_listed", "stored",
              "pages", "stopped", "errors", "note")


def _ordered(row: dict[str, Any]) -> dict[str, Any]:
    """Most useful fields first (the console shows a row's first fields)."""
    return {**{k: row[k] for k in _ROW_ORDER if k in row}, **{k: v for k, v in row.items() if k not in _ROW_ORDER}}


class VtSweepMixin:
    def vt_relations_sweep(self, targets: list[str] | str, relationship: str = "itw_urls", force: bool = False,
                           max_pages: int = 150, on_budget: str = "refuse",
                           wait_seconds: float = 20.0) -> dict[str, Any]:
        """Sweep one VT relationship for each target (a file hash, domain or IP) as a background job
        (poll with bulk_status); report only items that are new since the stored list.  Page 1 is
        always fetched (1 call): when the total and page 1 match the store, the target is
        'unchanged' and nothing else is spent.  force=True re-sweeps every page."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import virustotal as vt
            self._refresh_keys()
            raw = targets.replace(",", "\n").splitlines() if isinstance(targets, str) else list(targets or [])
            clean, warnings = [], []
            for t in raw:
                value = refang(str(t).strip())
                if not value:
                    continue
                kind, normalized = vt.target_kind(value)
                if kind not in vt.RELATIONSHIPS:
                    warnings.append(f"not a file hash, domain or IP, skipped: {value[:80]}")
                    continue
                if relationship not in vt.RELATIONSHIPS[kind]:
                    warnings.append(f"{relationship} is not a {kind} relationship, skipped: {value[:80]}")
                    continue
                clean.append((kind, normalized))
            clean = list(dict.fromkeys(clean))
            if not clean:
                return self._envelope("vt_relations_sweep", None, error="no usable targets", warnings=warnings)
            if len(clean) > SWEEP_MAX_TARGETS:
                return self._envelope("vt_relations_sweep", None,
                                      error=f"at most {SWEEP_MAX_TARGETS} targets per sweep (got {len(clean)})")
            mode = str(on_budget or "refuse").lower()
            if mode not in ("refuse", "trim"):
                return self._envelope("vt_relations_sweep", None, error="on_budget must be 'refuse' or 'trim'")
            reason = self._skip_reason("virustotal", "domain")  # key / mode check (hashes aren't a spec type)
            if reason:
                return self._envelope("vt_relations_sweep", None, error=reason)
            pages = max(1, min(int(max_pages or 150), SWEEP_MAX_PAGES))
            # Plan: one call per target for sure; full sweeps where the stored list gives the size.
            # A target never swept has no known size until its page 1: count it at max_pages
            # (an upper bound) and let the job record the real number after page 1.
            stored = {t: _load(f"{k}:{t}", relationship) for k, t in clean}
            first_calls = len(clean)
            unknown = [t for _k, t in clean if not (stored[t] or {}).get("total")]
            known_estimate = sum(min(pages, math.ceil(int(stored[t]["total"]) / PAGE_SIZE))
                                 for _k, t in clean if t not in unknown)
            full_estimate = known_estimate + pages * len(unknown)
            self._sync_vt_budget()
            remaining = (budget.snapshot("virustotal").get("remaining") or {}) if self.enforce_budgets else {}
            left = [v for w, v in remaining.items() if w in ("day", "month")]
            budget_left = min(left) if left else None
            limits = budget.limits_for("virustotal") if self.enforce_budgets else {}

            def minutes(calls: int) -> float:
                return round(calls / limits["minute"], 1) if limits.get("minute") else round(calls * SECONDS_PER_CALL / 60, 1)
            plan = {"virustotal": {"targets": len(clean), "calls_needed_min": first_calls,
                                   "calls_needed_if_changed": None if unknown else full_estimate,
                                   "calls_needed_max": full_estimate,
                                   "budget_left": budget_left,
                                   "fits": budget_left is None or ((known_estimate + len(unknown)) if force else first_calls) <= budget_left,
                                   "estimated_minutes_full": None if unknown else minutes(full_estimate),
                                   "estimated_minutes_max": minutes(full_estimate),
                                   "estimate_basis": ("per-minute limit" if limits.get("minute")
                                                      else f"~{SECONDS_PER_CALL} s per call (no per-minute limit)")}}
            if unknown:
                plan["virustotal"].update(size_unknown_targets=len(unknown),
                                          size_note=(f"{len(unknown)} target(s) never swept: size unknown until page 1 "
                                                     f"(up to max_pages={pages} calls each, {PAGE_SIZE} items a page); "
                                                     "each row's calls_planned shows the real count once page 1 is in"))
                warnings.append(f"first sweep of {len(unknown)} target(s): cost unknown until page 1, up to "
                                f"{pages * len(unknown)} calls (calls_needed_max)")
            if not plan["virustotal"]["fits"] and mode == "refuse":
                return self._envelope("vt_relations_sweep", None, error="budget_insufficient", plan=plan,
                                      warnings=warnings + [f"virustotal: {budget_left} calls left; nothing was run "
                                                           "(pass on_budget='trim' to sweep what fits)"],
                                      quota={"virustotal": budget.snapshot("virustotal")})
            job_id = uuid.uuid4().hex[:12]
            order = [t for _k, t in clean]
            job: dict[str, Any] = {
                "id": job_id, "kind": "vt_sweep", "status": "running", "total": len(clean), "done": 0,
                "started": time.monotonic(), "started_at": _utcnow(), "finished_at": None, "rows": {},
                "entities": {}, "order": order, "plan": plan, "skipped": [], "warnings": warnings,
                "trimmed": {}, "lock": threading.Lock(), "relationship": relationship, "new_items": [],
            }
            with self._bulk_lock:
                for old in [k for k, j in self._bulk_jobs.items() if j["status"] == "done"][:-BULK_KEEP_JOBS]:
                    self._bulk_jobs.pop(old, None)
                self._bulk_jobs[job_id] = job

            def worker() -> None:
                for kind, target in clean:
                    try:
                        row, new_items = self._sweep_one(kind, target, relationship, force, pages,
                                                         trim=(mode == "trim"))
                    except Exception as exc:  # one bad target never sinks the job
                        row, new_items = {"target": target, "type": kind,
                                          "errors": {"virustotal": type(exc).__name__}}, []
                    row = _ordered(row)
                    found = [e for e in (_entity(i, vt.RELATIONSHIPS[kind][relationship], target)
                                         for i in new_items) if e]
                    with job["lock"]:
                        job["rows"][target] = row
                        job["new_items"].extend(dict(i, target=target) for i in new_items)
                        self._merge_bulk_entities(job["entities"], target, found)
                        job["done"] += 1
                with job["lock"]:
                    job["status"] = "done"
                    job["finished_at"] = _utcnow()

            thread = threading.Thread(target=worker, name=f"vt-sweep-{job_id}", daemon=True)
            thread.start()
            thread.join(max(0.0, min(float(wait_seconds or 0), 120.0)))
            return self.bulk_status(job_id, _tool="vt_relations_sweep")
        return self._safe("vt_relations_sweep", None, run)

    def _sweep_page(self, kind: str, target: str, relationship: str, cursor: str | None) -> dict[str, Any]:
        from stealthops.enrichment.providers import virustotal as vt
        payload: dict[str, Any] = {}
        for _attempt in range(4):  # a per-minute limit: wait out the window instead of failing
            if self.enforce_budgets:
                budget.wait_for_minute("virustotal", 65.0)
            payload = self._vt_call(lambda key: vt.relations(target, relationship, key, PAGE_SIZE, cursor))
            if not (str(payload.get("error") or "").startswith("budget_exhausted")
                    and payload.get("window") == "minute"):
                break
        return payload

    def _sweep_one(self, kind: str, target: str, relationship: str, force: bool, pages: int,
                   trim: bool = False) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        store_key = f"{kind}:{target}"
        old = _load(store_key, relationship)
        known: dict[str, Any] = dict((old or {}).get("items") or {})
        row: dict[str, Any] = {"target": target, "type": kind, "relationship": relationship,
                               "previous_total": (old or {}).get("total"),
                               "previous_sweep": (old or {}).get("swept_at"), "calls_made": 0}
        first = self._sweep_page(kind, target, relationship, None)
        row["calls_made"] += 1
        if first.get("error"):
            row["errors"] = {"virustotal": str(first["error"])}
            if str(first["error"]).startswith("budget_exhausted"):
                row["hint"] = _VT_BUDGET_HINT
            return row, []
        total = first.get("total")
        page_items = [i for i in first.get("items") or [] if item_key(i)]
        unseen_on_page = [i for i in page_items if item_key(i) not in known]
        row["total"] = total
        # when VirusTotal's total last changed: a total that stays put for days means VT records no new
        # sightings (checked 2026-12-24: paging does not stop at 100 pages, EICAR paged past 4,400 items)
        total_since = (old or {}).get("total_since") if old and total == old.get("total") else _utcnow()
        if old and total == old.get("total") and total_since:
            row["total_unchanged_since"] = total_since
        if isinstance(total, int):
            row["calls_planned"] = min(pages, max(1, math.ceil(total / PAGE_SIZE)))
        baseline = not (old or {}).get("ever_complete")   # no complete sweep yet: nothing counts as "new"
        if old and old.get("complete") and not force and total == old.get("total") and not unseen_on_page:
            row.update(status="unchanged", new=0, stored=len(known))
            old["checked_at"] = _utcnow()
            old["total_since"] = total_since
            _save(store_key, relationship, old)
            return row, []
        # Changed (or first sweep, or forced): page through everything.  In refuse mode, a full
        # sweep that the budget can't cover stops here, after one call, instead of halfway.
        if not trim and self.enforce_budgets and row.get("calls_planned", 1) > 1:
            rem = budget.snapshot("virustotal").get("remaining") or {}
            left = [v for w, v in rem.items() if w in ("day", "month") and v is not None]
            if left and min(left) < row["calls_planned"] - 1:
                row.update(status="budget_insufficient", stored=len(known),
                           note=(f"a full sweep needs {row['calls_planned'] - 1} more calls, {min(left)} left; "
                                 "nothing stored (pass on_budget='trim' to sweep what fits)"))
                return row, []
        seen: dict[str, Any] = {}
        for item in page_items:
            seen[item_key(item)] = _compact(item)
        cursor = first.get("next_cursor")
        fetched = 1
        complete = not cursor
        while cursor and fetched < pages:
            if trim and self.enforce_budgets:
                rem = budget.snapshot("virustotal").get("remaining") or {}
                if any(v is not None and v <= 0 for w, v in rem.items() if w in ("day", "month")):
                    row["stopped"] = "budget"
                    break
            page = self._sweep_page(kind, target, relationship, cursor)
            row["calls_made"] += 1
            fetched += 1
            if page.get("error"):
                row["errors"] = {"virustotal": f"page {fetched}: {page['error']}"}
                break
            for item in page.get("items") or []:
                k = item_key(item)
                if k:
                    seen[k] = _compact(item)
            cursor = page.get("next_cursor")
            complete = not cursor
        if cursor and not row.get("errors") and not row.get("stopped"):
            row["stopped"] = f"max_pages ({pages})"
        now = _utcnow()
        new_keys = [k for k in seen if k not in known]
        new_items = [seen[k] for k in new_keys]
        merged = dict(known)
        for k, item in seen.items():
            merged[k] = dict(item, recorded_at=(known.get(k) or {}).get("recorded_at") or now)
        dropped = [k for k in known if k not in seen] if complete else []
        row.update(status="first_sweep" if baseline else ("swept" if complete else "partial"),
                   pages=fetched, swept_items=len(seen), new=len(new_items), stored=len(merged))
        if dropped:
            row["no_longer_listed"] = len(dropped)
            row["no_longer_listed_sample"] = dropped[:10]
        if not complete:
            row["note"] = "partial sweep: new items found so far are stored; run again to finish"
        elif isinstance(total, int) and len(seen) < total - PAGE_SIZE:
            row["possibly_capped"] = True
            row["cap_note"] = (f"VirusTotal reports {total} items but the pages ended after {len(seen)}: the "
                               "listing stops short of the total (items past that point aren't reachable this way)")
        _save(store_key, relationship, {
            "target": target, "kind": kind, "relationship": relationship, "total": total,
            # complete = this sweep reached the last page; a partial one must be finished next time
            "complete": complete, "ever_complete": complete or bool((old or {}).get("ever_complete")),
            "total_since": total_since,
            "swept_at": now if complete else (old or {}).get("swept_at"), "checked_at": now,
            "items": merged,
        })
        if baseline:
            # Until one sweep has covered every page, everything looks new, which says nothing.
            row["note"] = ("baseline stored; later sweeps report what is new" if complete else
                           "baseline partly stored (sweep stopped early): run again to complete it")
            return row, []
        return row, new_items


def sweep_extras(job: dict[str, Any], limit: int = 200) -> dict[str, Any]:
    """bulk_status additions for a vt_sweep job: the new items across targets, newest submission first."""
    items = sorted(job.get("new_items") or [], key=lambda i: str(i.get("first_submission") or ""), reverse=True)
    return {"relationship": job.get("relationship"), "new_item_count": len(items), "new_items": items[:limit],
            "order_note": ("VirusTotal lists relationship items in no date order (pages are not newest first); "
                           "total_unchanged_since = the date VirusTotal's total last changed"),
            "unchanged_targets": sum(1 for r in (job.get("rows") or {}).values() if r.get("status") == "unchanged")}
