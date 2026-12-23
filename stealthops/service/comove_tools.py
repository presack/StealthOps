"""comove: did several names move to the same new IP at about the same time?

On shared hosting, two names on one IP say little (the host has thousands of customers).  Names that
SWITCH to the same new IP within hours of each other are stronger: one account moving its sites.  This
job reads each name's A/AAAA history from passive DNS (dns_history scope=name: DNSDB, or the free
fallback), takes the first time each name was seen on each IP (an "arrival"), and per IP groups the
arrivals that fall inside window_hours.  Controls are names believed unrelated on the same hosting: when
they arrive inside the same window, the move was the hoster's (a migration), not the account's.

Passive-DNS first-seen is when the sensors first saw an answer, not when the record changed: a
low-traffic name can show up hours or days late.  So results are "first seen within N hours", never "changed
together", and a missed event is not evidence of independence.
"""
from __future__ import annotations

import re
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from stealthops import budget, entities as ent, noise
from stealthops.utils import refang
from stealthops.service._common import BULK_KEEP_JOBS, _host, _utcnow

COMOVE_MAX_NAMES = 50
COMOVE_MAX_CONTROLS = 20
METHOD_NOTE = ("arrival = the first time passive DNS saw the name on that IP (sensor first-seen, not the change "
               "time: low-traffic names can show up hours or days late). event = two or more study names "
               "arriving on one IP within window_hours. A control arriving in the same window means the "
               "hoster moved many customers (weak); an event on CDN / shared-platform space is weak too. "
               "A missing event is not evidence the names are unrelated.")
_TS_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?")


def _dt(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) and value > 0:
        return datetime.fromtimestamp(value / 1000 if value > 10**11 else value, timezone.utc)
    m = _TS_RE.search(str(value or ""))
    if not m:
        return None
    y, mo, d, hh, mm, ss = m.groups()
    return datetime(int(y), int(mo), int(d), int(hh or 0), int(mm or 0), int(ss or 0), tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%SZ")


def arrivals_from(results: Any, name: str) -> list[dict[str, Any]]:
    """Earliest sighting of the name on each IP in a dns_history result, oldest first, each with the IP
    it was on before (`from`, None for its first address)."""
    first: dict[str, datetime] = {}
    last: dict[str, datetime] = {}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            rtype = str(node.get("rrtype") or "").upper()
            owner = str(node.get("rrname") or node.get("query") or "").lower().rstrip(".")
            if rtype in ("A", "AAAA") and owner == name:
                seen = _dt(node.get("first_seen"))
                until = _dt(node.get("last_seen")) or seen
                values = node.get("rdata") if isinstance(node.get("rdata"), list) else [node.get("answer")]
                for v in values or []:
                    ip = str(v or "").strip()
                    if ip and ent.classify(ip) == "ip" and seen:
                        if ip not in first or seen < first[ip]:
                            first[ip] = seen
                        if until and (ip not in last or until > last[ip]):
                            last[ip] = until
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(results)
    ordered = sorted(first.items(), key=lambda kv: kv[1])
    out = []
    for i, (ip, seen) in enumerate(ordered):
        before = ordered[i - 1][0] if i else None
        out.append({"ip": ip, "first_seen": _iso(seen), "last_seen": _iso(last[ip]) if ip in last else None,
                    "from": before})
    return out


def analyze(rows: list[dict[str, Any]], window_hours: float) -> dict[str, Any]:
    """Events, name clusters, IPs shared without moving together, and the control picture."""
    window = window_hours * 3600
    by_ip: dict[str, list[tuple[datetime, str, str, str | None]]] = {}
    for r in rows:
        for a in r.get("arrivals") or []:
            seen = _dt(a.get("first_seen"))
            if seen:
                by_ip.setdefault(a["ip"], []).append((seen, r["target"], r.get("role", "study"), a.get("from")))
    events: list[dict[str, Any]] = []
    shared_apart: list[dict[str, Any]] = []
    for ip, items in by_ip.items():
        items.sort()
        study = [i for i in items if i[2] == "study"]
        if len({i[1] for i in study}) < 2:
            continue
        grouped: set[str] = set()
        start = 0
        while start < len(study):
            end = start
            while end + 1 < len(study) and (study[end + 1][0] - study[start][0]).total_seconds() <= window:
                end += 1
            group = study[start:end + 1]
            names = list(dict.fromkeys(g[1] for g in group))
            if len(names) >= 2:
                lo, hi = group[0][0], group[-1][0]
                controls = sorted({c[1] for c in items if c[2] == "control"
                                   and (lo - c[0]).total_seconds() <= window
                                   and (c[0] - hi).total_seconds() <= window})
                hosting = noise.cdn_for_ip(ip)
                event: dict[str, Any] = {
                    "ip": ip, "names": names, "name_count": len(names),
                    "first_seen_from": _iso(lo), "first_seen_to": _iso(hi),
                    "spread_hours": round((hi - lo).total_seconds() / 3600, 1),
                    "moved_from": {g[1]: g[3] for g in group},
                    "first_address": [g[1] for g in group if g[3] is None],
                    "control_hits": controls,
                }
                weak = []
                if controls:
                    weak.append(f"{len(controls)} control name(s) arrived in the same window: likely a hoster move")
                if hosting:
                    event["hosting"] = hosting
                    weak.append(f"{hosting}: shared address space")
                event["strength"] = "weak" if weak else "coordinated"
                if weak:
                    event["why_weak"] = "; ".join(weak)
                events.append(event)
                grouped.update(names)
                start = end + 1
            else:
                start += 1
        apart = sorted({i[1] for i in study} - grouped)
        if apart and len({i[1] for i in study}) >= 2:
            shared_apart.append({"ip": ip, "names": sorted({i[1] for i in study}),
                                 "not_in_any_event": apart,
                                 "note": "shared this IP but arrived more than window_hours apart"})
    events.sort(key=lambda e: (e["strength"] != "coordinated", -e["name_count"], e["first_seen_from"]))

    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            x = parent[x]
        return x
    for e in events:
        if e["strength"] != "coordinated":
            continue
        for n in e["names"][1:]:
            parent[find(n)] = find(e["names"][0])
    groups: dict[str, list[str]] = {}
    for n in parent:
        groups.setdefault(find(n), []).append(n)
    clusters = []
    for members in groups.values():
        if len(members) < 2:
            continue
        evs = [e for e in events if e["strength"] == "coordinated" and set(e["names"]) & set(members)]
        clusters.append({"names": sorted(members), "name_count": len(members), "coordinated_events": len(evs),
                         "ips": sorted({e["ip"] for e in evs})})
    clusters.sort(key=lambda c: (-c["coordinated_events"], -c["name_count"]))

    control_rows = [r for r in rows if r.get("role") == "control"]
    control_summary = None
    if control_rows:
        hit = sorted({c for e in events for c in e["control_hits"]})
        control_summary = {"controls": len(control_rows),
                           "with_history": sum(1 for r in control_rows if r.get("arrivals")),
                           "in_any_event_window": hit,
                           "note": ("no control arrived with the study names: the coordinated events are not "
                                    "explained by a hoster-wide move" if not hit else
                                    "controls moved with the study names in some windows: those events are weak")}
    return {"events": events, "clusters": clusters, "shared_ips_apart": shared_apart,
            "control_summary": control_summary}


class CoMoveMixin:
    def comove(self, names: list[str] | str, window_hours: float = 6, controls: list[str] | str | None = None,
               wait_seconds: float = 20.0, fresh: bool = False) -> dict[str, Any]:
        """Did these names move to the same new IP within window_hours?  Background job (poll with
        bulk_status; events appear when it is done).  controls = names believed unrelated on the same hosting."""
        def run() -> dict[str, Any]:
            self._refresh_keys()

            def parse(value: Any) -> list[str]:
                raw = value.replace(",", "\n").split() if isinstance(value, str) else list(value or [])
                return [_host(refang(str(d).strip())).lower().rstrip(".") for d in raw if str(d).strip()]
            warnings: list[str] = []
            roles: dict[str, str] = {}
            for role, hosts in (("study", parse(names)), ("control", parse(controls))):
                for host in hosts:
                    if ent.classify(host) != "domain":
                        warnings.append(f"not a host name, skipped: {host[:80]}")
                        continue
                    roles.setdefault(host, role)
            study = [n for n, r in roles.items() if r == "study"]
            ctrl = [n for n, r in roles.items() if r == "control"]
            if len(study) < 2:
                return self._envelope("comove", None, error="give at least two names")
            if len(study) > COMOVE_MAX_NAMES or len(ctrl) > COMOVE_MAX_CONTROLS:
                return self._envelope("comove", None, error=f"at most {COMOVE_MAX_NAMES} names and "
                                                            f"{COMOVE_MAX_CONTROLS} controls per job")
            try:
                window = float(window_hours if window_hours is not None else 6)
            except (TypeError, ValueError):
                return self._envelope("comove", None, error="window_hours must be a number")
            window = max(0.5, min(window, 720.0))
            order = study + ctrl
            source = "dnsdb" if self.manager._keys.get("dnsdb") else "mnemonic"
            plan: dict[str, Any] = {"passive_dns": {"source": source, "names": len(order),
                                                    "calls_needed_max": 2 * len(order),
                                                    "note": "dns_history per name (A and AAAA: one query each); "
                                                            "cached answers cost nothing"}}
            if source == "dnsdb" and self.enforce_budgets:
                left = [v for w, v in (budget.snapshot("dnsdb").get("remaining") or {}).items() if w in ("day", "month")]
                if left and min(left) < 2 * len(order):
                    warnings.append(f"dnsdb: {min(left)} calls left for up to {2 * len(order)} needed: later names "
                                    "may fail (rows show the error)")
            if source == "mnemonic":
                warnings.append("no DNSDB key: Mnemonic passive DNS (smaller coverage, day-level dates): use a "
                                "window of 24 hours or more")
            if not ctrl:
                warnings.append("no controls: a hoster moving all its customers at once looks the same as one "
                                "account moving its sites; add 3-5 unrelated names from the same hosting")
            job_id = uuid.uuid4().hex[:12]
            job: dict[str, Any] = {
                "id": job_id, "kind": "comove", "status": "running", "total": len(order), "done": 0,
                "started": time.monotonic(), "started_at": _utcnow(), "finished_at": None, "rows": {},
                "entities": {}, "order": order, "plan": plan, "skipped": [], "warnings": warnings,
                "trimmed": {}, "lock": threading.Lock(), "window_hours": window,
            }
            with self._bulk_lock:
                for old in [k for k, j in self._bulk_jobs.items() if j["status"] == "done"][:-BULK_KEEP_JOBS]:
                    self._bulk_jobs.pop(old, None)
                self._bulk_jobs[job_id] = job

            def worker() -> None:
                for n in order:
                    try:
                        row = self._comove_row(n, roles[n], fresh)
                    except Exception as exc:  # one bad name never sinks the job
                        row = {"target": n, "type": "domain", "role": roles[n], "errors": {"job": type(exc).__name__}}
                    with job["lock"]:
                        job["rows"][n] = row
                        job["done"] += 1
                with job["lock"]:
                    job["status"] = "done"
                    job["finished_at"] = _utcnow()

            thread = threading.Thread(target=worker, name=f"comove-{job_id}", daemon=True)
            thread.start()
            thread.join(max(0.0, min(float(wait_seconds or 0), 120.0)))
            return self.bulk_status(job_id, _tool="comove")
        return self._safe("comove", None, run)

    def _comove_row(self, name: str, role: str, fresh: bool) -> dict[str, Any]:
        from stealthops.service import _SUBCALL
        token = _SUBCALL.set(True)
        try:
            pdns = self.dns_history(name, scope="name", rrtype="A,AAAA", rrset_limit=200, fresh=fresh)
        finally:
            _SUBCALL.reset(token)
        row: dict[str, Any] = {"target": name, "type": "domain", "role": role}
        results = pdns.get("results") or {}
        row["arrivals"] = arrivals_from(results, name)
        row["ip_count"] = len(row["arrivals"])
        ok = sorted(p for p, r in results.items() if isinstance(r, dict) and r.get("ok"))
        if ok:
            row["source"] = ", ".join(ok)
        errors = {p: str(r.get("error"))[:120] for p, r in results.items()
                  if isinstance(r, dict) and r.get("error") and p not in ok}
        if pdns.get("error"):
            errors["passive_dns"] = str(pdns["error"])[:120]
        if errors:
            row["errors"] = errors
        if any("limited to" in str(w) for w in pdns.get("warnings") or []):
            row["note"] = "passive DNS row limit reached: older addresses may be missing"
        if not row["arrivals"] and not errors:
            row["note"] = "no A/AAAA history (a CNAME-only name moves with its target: compare the targets)"
        return row


def comove_extras(job: dict[str, Any], page: list[dict[str, Any]]) -> dict[str, Any]:
    """bulk_status additions for a comove job."""
    rows = [job["rows"][n] for n in job["order"] if n in job["rows"]]
    out = analyze(rows, job["window_hours"])
    for i, r in enumerate(page):   # the console shows a row's first fields: keep arrivals short there
        arrivals = r.get("arrivals") or []
        page[i] = {"target": r["target"], "role": r.get("role"), "ip_count": r.get("ip_count", 0),
                   "latest": (f"{arrivals[-1]['ip']} since {arrivals[-1]['first_seen'][:16]}" if arrivals else None),
                   **{k: v for k, v in r.items() if k not in ("target", "role", "ip_count")}}
    def members(names: list[str]) -> str:
        return ", ".join(names[:12]) + (" ..." if len(names) > 12 else "")
    # the console shows scalars only: joined names first
    out["events"] = [{"strength": e["strength"], "ip": e["ip"], "members": members(e["names"]),
                      "spread_hours": e["spread_hours"], **e} for e in out["events"]]
    out["clusters"] = [{"members": members(c["names"]), **c} for c in out["clusters"]]
    out["shared_ips_apart"] = [{"ip": a["ip"], "members": members(a["names"]),
                                "not_together": members(a["not_in_any_event"]), **a} for a in out["shared_ips_apart"]]
    if out.get("control_summary"):
        out["control_note"] = out["control_summary"]["note"]
    out["window_hours"] = job["window_hours"]
    out["method_note"] = METHOD_NOTE
    out["event_counts"] = {"coordinated": sum(1 for e in out["events"] if e["strength"] == "coordinated"),
                           "weak": sum(1 for e in out["events"] if e["strength"] == "weak")}
    if out["control_summary"] is None:
        out.pop("control_summary")
    return out
