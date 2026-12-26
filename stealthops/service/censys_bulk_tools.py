"""censys_history_bulk: Censys host timelines for many IPs as one job (mixed into StealthService).

Passive (Censys history only, never contacts the IPs).  Each IP runs `censys_history` (same cache and
credits: one credit per page of 100 events); rows keep only what a tracker needs: per port the current
title / status / certificate / server with first and last seen, the titles each IP showed with their last
sighting, and the title / status / certificate / server changes.  bulk_status adds co-change events: two or
more study IPs whose service changed to the SAME new value (title, status, certificate, server) within
window_hours, i.e. a batch of panels switched together.  A control host that made the same change in the
window makes the event weak (a hoster- or CDN-wide change); so does CDN space.
"""

from __future__ import annotations

import ipaddress
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any

from stealthops import budget, cache, noise
from stealthops.utils import refang
from stealthops.service._common import BULK_KEEP_JOBS, _utcnow

CENSYS_BULK_MAX_IPS = 50
CENSYS_BULK_MAX_CONTROLS = 20
WATCHED = ("title", "status", "cert_sha256", "server")
CENSYS_BULK_WORKERS = 3
METHOD_NOTE = ("co-change events group service changes to the same new value (title, status, certificate, "
               "server) seen by Censys within window_hours on two or more study IPs. Censys scan time is when "
               "Censys looked, not when the change happened: say 'seen within N hours'. Controls that changed "
               "the same way in the window make an event weak (a hoster-wide change); no event proves nothing.")


def _parse_time(text: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def compact_row(ip: str, role: str, env: dict[str, Any]) -> dict[str, Any]:
    """The short form of one censys_history envelope."""
    block = (env.get("results") or {}).get("censys") or {}
    data = block.get("data") or {}
    row: dict[str, Any] = {"target": ip, "type": "ip", "role": role, "credit_cost": env.get("credit_cost", 0)}
    error = env.get("error") or block.get("error")
    if error:
        row.update(status="error", errors={"censys": str(error)[:160]})
        return row
    ports = []
    titles: dict[str, dict[str, Any]] = {}
    for port, spans in (data.get("ports") or {}).items():
        if not spans:
            continue
        last = spans[-1]
        ports.append({"port": port, **{k: last.get(k) for k in WATCHED if last.get(k) not in (None, "")},
                      "first_seen": last.get("first_seen"), "last_seen": last.get("last_seen")})
        for span in spans:
            title = span.get("title")
            if title and str(span.get("last_seen") or "") >= str((titles.get(title) or {}).get("last_seen") or ""):
                titles[title] = {"title": title, "port": port, "last_seen": span.get("last_seen")}
    ports.sort(key=lambda p: str(p.get("last_seen") or ""), reverse=True)
    changes = []
    for change in data.get("changes") or []:
        if change.get("type") != "service_changed" or not isinstance(change.get("after"), dict):
            continue
        for field in WATCHED:
            if field in change["after"]:
                changes.append({"time": change.get("time"), "port": change.get("port"), "field": field,
                                "before": (change.get("before") or {}).get(field), "after": change["after"][field]})
    by_title = sorted(titles.values(), key=lambda t: str(t["last_seen"] or ""), reverse=True)
    row.update(status="ok" if ports else "no_history",
               last_title=(by_title[0]["title"] if by_title else None),
               ports=ports, last_seen_by_title=by_title[:10], changes=changes[-50:])
    if data.get("complete") is False:
        row["covered_back_to"] = data.get("covered_back_to")
    return row


def analyze(rows: list[dict[str, Any]], window_hours: float, min_shared: int = 1) -> dict[str, Any]:
    """Co-change events, pairs and clusters from compact rows."""
    window = window_hours * 3600
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        for c in row.get("changes") or []:
            when = _parse_time(c.get("time"))
            if when is None or c.get("after") in (None, ""):
                continue
            groups.setdefault((c["field"], str(c["after"])), []).append(
                {"ip": row["target"], "role": row.get("role"), "when": when, **c})
    events: list[dict[str, Any]] = []
    for (field, after), items in groups.items():
        items.sort(key=lambda i: i["when"])
        i = 0
        while i < len(items):
            start = items[i]["when"]
            chunk = [x for x in items[i:] if (x["when"] - start).total_seconds() <= window]
            i += len(chunk)
            study = sorted({x["ip"] for x in chunk if x["role"] != "control"})
            if len(study) < 2:
                continue
            controls = sorted({x["ip"] for x in chunk if x["role"] == "control"})
            cdn = sorted({ip for ip in study if noise.cdn_for_ip(ip)})
            last = max(x["when"] for x in chunk)
            event = {"field": field, "new_value": after[:200], "ips": study, "ip_count": len(study),
                     "ports": sorted({str(x["port"]) for x in chunk if x["role"] != "control"}),
                     "first": start.isoformat().replace("+00:00", "Z"), "last": last.isoformat().replace("+00:00", "Z"),
                     "spread_hours": round((last - start).total_seconds() / 3600, 2),
                     "before_values": sorted({str(x["before"])[:120] for x in chunk if x.get("before") not in (None, "")})[:5],
                     "strength": "weak" if (controls or cdn) else "coordinated"}
            if controls:
                event["control_hits"] = controls
            if cdn:
                event["why_weak"] = f"CDN space: {', '.join(cdn[:5])}"
            elif controls:
                event["why_weak"] = "control host(s) made the same change in the window"
            events.append(event)
    events.sort(key=lambda e: (e["strength"] != "coordinated", -e["ip_count"], e["first"]))
    pair_counts: dict[tuple[str, str], int] = {}
    for e in events:
        if e["strength"] != "coordinated":
            continue
        for a in range(len(e["ips"])):
            for b in range(a + 1, len(e["ips"])):
                key = (e["ips"][a], e["ips"][b])
                pair_counts[key] = pair_counts.get(key, 0) + 1
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            x = parent[x]
        return x
    for (a, b), n in pair_counts.items():
        if n >= min_shared:
            parent[find(a)] = find(b)
    members: dict[str, list[str]] = {}
    for ip in list(parent):
        members.setdefault(find(ip), []).append(ip)
    clusters = []
    for ips in members.values():
        if len(ips) < 2:
            continue
        ips.sort()
        mine = [e for e in events if e["strength"] == "coordinated" and set(e["ips"]) & set(ips)]
        clusters.append({"ips": ips, "ip_count": len(ips), "events": len(mine),
                         "first_event": min(e["first"] for e in mine), "last_event": max(e["last"] for e in mine),
                         "fields": sorted({e["field"] for e in mine})})
    clusters.sort(key=lambda c: -c["ip_count"])
    windows = [(e["field"], e["new_value"], _parse_time(e["first"]), _parse_time(e["last"])) for e in events]
    controls = [r for r in rows if r.get("role") == "control"]
    unchanged = [r["target"] for r in controls
                 if not any(c.get("field") == f and str(c.get("after")) == v and first and last
                            and (_parse_time(c.get("time")) or first) >= first - _td(window)
                            and (_parse_time(c.get("time")) or last) <= last + _td(window)
                            for c in r.get("changes") or [] for f, v, first, last in windows)]
    return {"events": events, "event_counts": {"coordinated": sum(e["strength"] == "coordinated" for e in events),
                                               "weak": sum(e["strength"] == "weak" for e in events)},
            "pairs": [{"ips": list(k), "shared_changes": n} for k, n in
                      sorted(pair_counts.items(), key=lambda kv: -kv[1])][:50],
            "clusters": clusters, "controls_unchanged": unchanged}


def _td(seconds: float) -> Any:
    from datetime import timedelta
    return timedelta(seconds=seconds)


def censys_bulk_extras(job: dict[str, Any], page: list[dict[str, Any]]) -> dict[str, Any]:
    rows = [job["rows"][t] for t in job["order"] if t in job["rows"]]
    out = analyze(rows, job["window_hours"], job.get("min_shared", 1))
    for i, r in enumerate(page):   # the console shows a row's first fields
        page[i] = {"target": r["target"], "role": r.get("role"), "status": r.get("status"),
                   "last_title": r.get("last_title"), **r}

    def short(ips: list[str]) -> str:
        return ", ".join(ips[:12]) + (" ..." if len(ips) > 12 else "")
    out["events"] = [{"strength": e["strength"], "field": e["field"], "new_value": e["new_value"][:80],
                      "members": short(e["ips"]), "first": e["first"], **e} for e in out["events"]]
    out["clusters"] = [{"members": short(c["ips"]), **c} for c in out["clusters"]]
    out.update(window_hours=job["window_hours"], min_shared=job.get("min_shared", 1), method_note=METHOD_NOTE)
    failed = [r["target"] for r in rows if r.get("status") == "error"]
    if failed:
        out["rerun_ips"] = failed
    return out


class CensysBulkMixin:
    def censys_history_bulk(self, ips: list[str] | str, days: int = 30, max_pages: int = 3,
                            window_hours: float = 6, controls: list[str] | str | None = None,
                            min_shared: int = 1, on_budget: str = "refuse", wait_seconds: float = 20.0,
                            fresh: bool = False) -> dict[str, Any]:
        """Censys history for up to 50 IPs (+20 controls) as a job polled with bulk_status: short rows
        (per port current title / status / cert / server with first and last seen, last_seen_by_title,
        watched changes) and co-change events (IPs that changed to the same new value within window_hours).
        Credits: one per page of 100 events per uncached IP (max_pages each), planned first; on_budget
        refuse | trim."""
        def run() -> dict[str, Any]:
            self._refresh_keys()
            not_ready = self._censys_ready("censys_history_bulk", None, "bulk")
            if not_ready:
                return not_ready

            def parse(value: Any) -> list[str]:
                raw = value.replace(",", "\n").split() if isinstance(value, str) else list(value or [])
                return [refang(str(v).strip()) for v in raw if str(v).strip()]
            warnings: list[str] = []
            roles: dict[str, str] = {}
            for role, values in (("study", parse(ips)), ("control", parse(controls))):
                for value in values:
                    try:
                        if not ipaddress.ip_address(value).is_global:
                            raise ValueError
                    except ValueError:
                        warnings.append(f"not a public IP address, skipped: {value[:60]}")
                        continue
                    roles.setdefault(value, role)
            study = [ip for ip, r in roles.items() if r == "study"]
            ctrl = [ip for ip, r in roles.items() if r == "control"]
            if not study:
                return self._envelope("censys_history_bulk", None, error="give at least one public IP address")
            if len(study) > CENSYS_BULK_MAX_IPS or len(ctrl) > CENSYS_BULK_MAX_CONTROLS:
                return self._envelope("censys_history_bulk", None, error=f"at most {CENSYS_BULK_MAX_IPS} IPs and "
                                                                         f"{CENSYS_BULK_MAX_CONTROLS} controls per job")
            try:
                span_days = max(1, min(int(days or 30), 730))
                pages = max(1, min(int(max_pages or 3), 50))
                window = max(0.5, min(float(window_hours if window_hours is not None else 6), 720.0))
                shared = max(1, min(int(min_shared or 1), 50))
            except (TypeError, ValueError):
                return self._envelope("censys_history_bulk", None,
                                      error="days, max_pages, window_hours and min_shared must be numbers")
            mode = str(on_budget or "refuse").lower()
            if mode not in ("refuse", "trim"):
                return self._envelope("censys_history_bulk", None, error="on_budget must be refuse or trim")
            order = study + ctrl
            uncached = [ip for ip in order if fresh or cache.get(f"{ip}\x1f{span_days}\x1f{pages}",
                                                                 "censys:history") is None]
            self._censys_budget_sync()
            remaining = budget.snapshot("censys").get("remaining") or {}
            left = [v for w, v in remaining.items() if w in ("day", "month") and v is not None]
            budget_left = min(left) if left and self.enforce_budgets else None
            needed = len(uncached) * pages
            plan = {"censys": {"ips": len(order), "uncached": len(uncached), "pages_per_ip": pages,
                               "credits_needed_max": needed, "budget_left": budget_left,
                               "fits": budget_left is None or needed <= budget_left,
                               "note": "1 credit per page of 100 events; IPs with few events stop early, cached "
                                       "histories cost nothing"}}
            skipped: list[dict[str, Any]] = []
            if budget_left is not None and needed > budget_left:
                if mode == "refuse":
                    return self._envelope("censys_history_bulk", None, error="budget_insufficient", plan=plan,
                                          warnings=warnings + [f"censys: up to {needed} credits needed, {budget_left} "
                                                               "left; nothing was run (on_budget='trim' runs what "
                                                               "fits, or lower max_pages)"])
                fit = budget_left // pages
                drop = uncached[fit:]
                skipped = [{"target": ip, "reason": "censys budget"} for ip in drop]
                order = [ip for ip in order if ip not in set(drop)]
                warnings.append(f"censys: budget allows {fit} of {len(uncached)} uncached IPs; {len(drop)} skipped")
            if not ctrl:
                warnings.append("no controls: a hoster changing every customer's default page at once looks like one "
                                "operator; add 3-5 unrelated IPs from the same hosting as controls")
            job_id = uuid.uuid4().hex[:12]
            job: dict[str, Any] = {
                "id": job_id, "kind": "censys_history_bulk", "status": "running", "total": len(order), "done": 0,
                "started": time.monotonic(), "started_at": _utcnow(), "finished_at": None, "rows": {},
                "entities": {}, "order": order, "plan": plan, "skipped": skipped, "warnings": warnings,
                "trimmed": {}, "lock": threading.Lock(), "window_hours": window, "min_shared": shared,
            }
            with self._bulk_lock:
                for old in [k for k, j in self._bulk_jobs.items() if j["status"] == "done"][:-BULK_KEEP_JOBS]:
                    self._bulk_jobs.pop(old, None)
                self._bulk_jobs[job_id] = job

            def one(ip: str) -> None:
                from stealthops.service import _SUBCALL
                token = _SUBCALL.set(True)
                try:
                    env = self.censys_history(ip, days=span_days, max_pages=pages, fresh=fresh)
                    row = compact_row(ip, roles[ip], env)
                except Exception as exc:  # one bad IP never sinks the job
                    row = {"target": ip, "type": "ip", "role": roles[ip], "status": "error",
                           "errors": {"job": type(exc).__name__}}
                finally:
                    _SUBCALL.reset(token)
                with job["lock"]:
                    job["rows"][ip] = row
                    job["done"] += 1

            def worker() -> None:
                with ThreadPoolExecutor(max_workers=CENSYS_BULK_WORKERS) as pool:
                    list(pool.map(one, order))
                with job["lock"]:
                    job["status"] = "done"
                    job["finished_at"] = _utcnow()

            thread = threading.Thread(target=worker, name=f"censys-bulk-{job_id}", daemon=True)
            thread.start()
            thread.join(max(0.0, min(float(wait_seconds or 0), 120.0)))
            return self.bulk_status(job_id, _tool="censys_history_bulk")
        return self._safe("censys_history_bulk", None, run)
