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
COMOVE_PER_APEX = 10      # host names taken under each names_from / case apex
COMOVE_MAX_APEXES = 10
COMOVE_MAX_CONTROLS = 20
COMOVE_RRSET_LIMIT = 1000      # per record type; same cost as 200 (one query per type), keeps old arrivals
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


def address_rows(results: Any, name: str) -> int:
    """A/AAAA rows of the name anywhere in a dns_history result (to tell "not parsed" from "no history")."""
    found = 0

    def walk(node: Any) -> None:
        nonlocal found
        if isinstance(node, dict):
            owner = str(node.get("rrname") or node.get("query") or "").lower().rstrip(".")
            if str(node.get("rrtype") or "").upper() in ("A", "AAAA") and owner == name:
                found += 1
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(results)
    return found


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


def _events(rows: list[dict[str, Any]], window_hours: float, controls_as_study: bool = False
            ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(events, shared_ips_apart).  controls_as_study: controls take part like study names (used by the
    sensitivity table to see whether a control would join a cluster)."""
    window = window_hours * 3600
    by_ip: dict[str, list[tuple[datetime, str, str, str | None]]] = {}
    for r in rows:
        role = "study" if controls_as_study else r.get("role", "study")
        for a in r.get("arrivals") or []:
            seen = _dt(a.get("first_seen"))
            if seen:
                by_ip.setdefault(a["ip"], []).append((seen, r["target"], role, a.get("from")))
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
    return events, shared_apart


def _pairs(events: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    """Per pair of names: the coordinated moves they share."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for e in events:
        if e["strength"] != "coordinated":
            continue
        names = sorted(e["names"])
        for i, x in enumerate(names):
            for y in names[i + 1:]:
                p = out.setdefault((x, y), {"names": [x, y], "shared_moves": 0, "ips": set(), "dates": []})
                p["shared_moves"] += 1
                p["ips"].add(e["ip"])
                p["dates"].append(e["first_seen_from"])
    return out


def _components(nodes: set[str], edges: list[tuple[str, str]]) -> list[set[str]]:
    adj: dict[str, set[str]] = {n: set() for n in nodes}
    for x, y in edges:
        if x in adj and y in adj:
            adj[x].add(y)
            adj[y].add(x)
    seen: set[str] = set()
    comps = []
    for n in sorted(adj):
        if n in seen:
            continue
        comp, stack = set(), [n]
        while stack:
            cur = stack.pop()
            if cur in comp:
                continue
            comp.add(cur)
            stack.extend(adj[cur] - comp)
        seen |= comp
        comps.append(comp)
    return comps


def _clusters(pairs: dict[tuple[str, str], dict[str, Any]], min_shared: int) -> list[set[str]]:
    edges = [k for k, p in pairs.items() if p["shared_moves"] >= min_shared]
    nodes = {n for e in edges for n in e}
    return [c for c in _components(nodes, edges) if len(c) >= 2]


def _bridges(members: set[str], edges: list[tuple[str, str]]) -> list[str]:
    """Names whose removal splits the cluster (the name that chains two groups together)."""
    out = []
    for n in sorted(members):
        rest = members - {n}
        if len(_components(rest, [e for e in edges if n not in e])) >= 2:
            out.append(n)
    return out


SENSITIVITY_WINDOWS = (1, 3, 6, 24)
SENSITIVITY_MIN_SHARED = (1, 2, 3, 4)


def sensitivity(rows: list[dict[str, Any]], window_hours: float) -> list[dict[str, Any]]:
    """window x min_shared -> clusters, largest cluster, and controls that would join a cluster if they
    were study names (the false-positive measure).  Computed from the arrivals already fetched."""
    controls = {r["target"] for r in rows if r.get("role") == "control"}
    out = []
    for w in sorted({*SENSITIVITY_WINDOWS, window_hours}):
        events, _ = _events(rows, w)
        events_c, _ = _events(rows, w, controls_as_study=True) if controls else ([], [])
        pairs, pairs_c = _pairs(events), _pairs(events_c)
        for m in SENSITIVITY_MIN_SHARED:
            clusters = _clusters(pairs, m)
            joined = sorted({n for c in _clusters(pairs_c, m) if c - controls for n in c & controls})
            out.append({"window_hours": w, "min_shared": m, "clusters": len(clusters),
                        "largest": max((len(c) for c in clusters), default=0),
                        "names_clustered": sum(len(c) for c in clusters),
                        **({"controls_joining": len(joined)} if controls else {}),
                        **({"controls_joined": ", ".join(joined[:6])} if joined else {})})
    return out


def sensitivity_table(cells: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per window, one column per min_shared: "clusters / largest [/ controls joining]"."""
    rows: dict[float, dict[str, Any]] = {}
    for c in cells:
        row = rows.setdefault(c["window_hours"], {"window_hours": c["window_hours"]})
        text = f"{c['clusters']} clusters, largest {c['largest']}"
        if "controls_joining" in c:
            text += f", {c['controls_joining']} controls joining"
        row[f"min_shared_{c['min_shared']}"] = text
    return [rows[w] for w in sorted(rows)]


def analyze(rows: list[dict[str, Any]], window_hours: float, min_shared: int = 2) -> dict[str, Any]:
    """Events, pairs, name clusters (pairs sharing >= min_shared coordinated moves), IPs shared without
    moving together, and the control picture."""
    events, shared_apart = _events(rows, window_hours)
    pairs = _pairs(events)
    pair_rows = []
    for (x, y), p in pairs.items():
        dates = sorted(p["dates"])
        pair_rows.append({"names": [x, y], "shared_moves": p["shared_moves"], "distinct_ips": len(p["ips"]),
                          "first_shared": dates[0], "last_shared": dates[-1],
                          "span_days": round((_dt(dates[-1]) - _dt(dates[0])).total_seconds() / 86400, 1),
                          "linked": p["shared_moves"] >= min_shared})
    pair_rows.sort(key=lambda r: (-r["shared_moves"], -r["distinct_ips"], r["names"]))

    edges = [k for k, p in pairs.items() if p["shared_moves"] >= min_shared]
    clusters = []
    for members in _clusters(pairs, min_shared):
        inner = [e for e in edges if e[0] in members and e[1] in members]
        evs = [e for e in events if e["strength"] == "coordinated" and len(set(e["names"]) & members) >= 2]
        dates = sorted(e["first_seen_from"] for e in evs)
        cluster: dict[str, Any] = {
            "names": sorted(members), "name_count": len(members), "coordinated_events": len(evs),
            "ips": sorted({e["ip"] for e in evs}),
            "first_event": dates[0] if dates else None, "last_event": dates[-1] if dates else None,
            "weakest_link": min(pairs[e]["shared_moves"] for e in inner) if inner else None,
        }
        bridges = _bridges(members, inner)
        if bridges:
            cluster["bridge_names"] = bridges
            cluster["bridge_note"] = ("removing one of these names splits the cluster: check whether its moves "
                                      "with each side fall in different periods")
        clusters.append(cluster)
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
    return {"events": events, "pairs": pair_rows, "clusters": clusters, "shared_ips_apart": shared_apart,
            "control_summary": control_summary, "min_shared": min_shared}


class CoMoveMixin:
    def comove(self, names: list[str] | str | None = None, window_hours: float = 6,
               controls: list[str] | str | None = None, wait_seconds: float = 20.0, fresh: bool = False,
               min_shared: int = 2, job_id: str | None = None, names_from: list[str] | str | None = None,
               case: str | None = None, per_apex: int = COMOVE_PER_APEX) -> dict[str, Any]:
        """Did these names move to the same new IP within window_hours?  Background job (poll with
        bulk_status; events appear when it is done).  controls = names believed unrelated on the same hosting.
        min_shared = coordinated moves a pair must share to link it in a cluster.  job_id = re-analyse a
        finished comove job with new window_hours / min_shared (no new queries; returns a new job id).
        names_from = apex domains to expand into the host names passive DNS saw under them (DNSDB, one
        subdomain query per apex; up to per_apex names each, most recently seen first); case = the same for
        the registered domains of a case's domain entities (its own host names are kept too)."""
        try:
            min_shared = max(1, min(int(min_shared if min_shared is not None else 2), 50))
        except (TypeError, ValueError):
            return self._envelope("comove", None, error="min_shared must be a whole number")

        def window_of(value: Any) -> float | None:
            try:
                return max(0.5, min(float(value if value is not None else 6), 720.0))
            except (TypeError, ValueError):
                return None

        def reanalyse() -> dict[str, Any]:
            with self._bulk_lock:
                old = self._bulk_jobs.get(str(job_id))
            if not old or old.get("kind") != "comove":
                return self._envelope("comove", None, error="unknown comove job_id (jobs live in this process only)")
            if old["status"] != "done":
                return self._envelope("comove", None, error="that job is still running: poll it with bulk_status")
            window = window_of(window_hours)
            if window is None:
                return self._envelope("comove", None, error="window_hours must be a number")
            new_id = uuid.uuid4().hex[:12]
            with old["lock"]:
                job = {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
                       for k, v in old.items() if k != "lock"}
            job.update(id=new_id, lock=threading.Lock(), window_hours=window, min_shared=min_shared,
                       reanalysis_of=old["id"])
            with self._bulk_lock:
                self._bulk_jobs[new_id] = job
            return self.bulk_status(new_id, _tool="comove")

        def run() -> dict[str, Any]:
            if job_id:
                return reanalyse()
            self._refresh_keys()

            def parse(value: Any) -> list[str]:
                raw = value.replace(",", "\n").split() if isinstance(value, str) else list(value or [])
                return [_host(refang(str(d).strip())).lower().rstrip(".") for d in raw if str(d).strip()]
            warnings: list[str] = []
            roles: dict[str, str] = {}
            study_in = parse(names)
            apexes = parse(names_from)
            if case:
                from stealthops import cases, psl
                try:
                    hosts = [str(e["value"]).lower() for e in cases.get_entities(str(case), etype="domain",
                                                                                include_noise=False)]
                except Exception as exc:
                    return self._envelope("comove", None, error=f"case {case}: {type(exc).__name__}: {exc}"[:200])
                if not hosts:
                    return self._envelope("comove", None, error=f"case {case} has no domain entities "
                                                                "(noise excluded)")
                study_in += hosts
                apexes += [a for a in (psl.registration_domain(h) for h in hosts) if a]
            apexes = list(dict.fromkeys(a for a in apexes if ent.classify(a) == "domain"))
            if apexes:
                try:
                    cap = max(1, min(int(per_apex or COMOVE_PER_APEX), COMOVE_MAX_NAMES))
                except (TypeError, ValueError):
                    return self._envelope("comove", None, error="per_apex must be a whole number")
                if not self.manager._keys.get("dnsdb"):
                    warnings.append("no DNSDB key: names_from / case can't list host names under a domain (the "
                                    "free passive-DNS fallback answers exact names only); the apex names are used")
                    study_in += apexes
                else:
                    if len(apexes) > COMOVE_MAX_APEXES:
                        warnings.append(f"{len(apexes) - COMOVE_MAX_APEXES} apex domains not expanded (at most "
                                        f"{COMOVE_MAX_APEXES})")
                        apexes = apexes[:COMOVE_MAX_APEXES]
                    for apex, (found, error, total) in zip(apexes, _parallel_map(
                            lambda a: self._comove_expand(a, cap, fresh), apexes)):
                        study_in += [apex] + found
                        if error:
                            warnings.append(f"{apex}: host names unavailable ({error}); the apex alone is used")
                        elif total > len(found):
                            warnings.append(f"{apex}: {len(found)} of {total} host names used (per_apex={cap}, "
                                            "most recently seen first)")
                study_in = list(dict.fromkeys(study_in))
                if len(study_in) > COMOVE_MAX_NAMES:
                    warnings.append(f"{len(study_in) - COMOVE_MAX_NAMES} names dropped: at most "
                                    f"{COMOVE_MAX_NAMES} per job (lower per_apex or split the domains)")
                    study_in = study_in[:COMOVE_MAX_NAMES]
            for role, hosts in (("study", study_in), ("control", parse(controls))):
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
            window = window_of(window_hours)
            if window is None:
                return self._envelope("comove", None, error="window_hours must be a number")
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
            new_job = uuid.uuid4().hex[:12]
            job: dict[str, Any] = {
                "id": new_job, "kind": "comove", "status": "running", "total": len(order), "done": 0,
                "started": time.monotonic(), "started_at": _utcnow(), "finished_at": None, "rows": {},
                "entities": {}, "order": order, "plan": plan, "skipped": [], "warnings": warnings,
                "trimmed": {}, "lock": threading.Lock(), "window_hours": window,
                "min_shared": min_shared,
            }
            with self._bulk_lock:
                for old in [k for k, j in self._bulk_jobs.items() if j["status"] == "done"][:-BULK_KEEP_JOBS]:
                    self._bulk_jobs.pop(old, None)
                self._bulk_jobs[new_job] = job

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

            thread = threading.Thread(target=worker, name=f"comove-{new_job}", daemon=True)
            thread.start()
            thread.join(max(0.0, min(float(wait_seconds or 0), 120.0)))
            return self.bulk_status(new_job, _tool="comove")
        return self._safe("comove", None, run)

    def _comove_expand(self, apex: str, cap: int, fresh: bool) -> tuple[list[str], str | None, int]:
        """(host names under apex with A/AAAA history, most recently seen first; error; how many there were)."""
        from stealthops.service import _SUBCALL
        token = _SUBCALL.set(True)
        try:
            pdns = self.dns_history(apex, providers=["dnsdb"], scope="subdomains", fresh=fresh)
        finally:
            _SUBCALL.reset(token)
        block = (pdns.get("results") or {}).get("dnsdb") or {}
        if pdns.get("error") or block.get("error"):
            return [], str(pdns.get("error") or block.get("error"))[:120], 0
        data = block.get("data") or {}
        latest: dict[str, str] = {}
        for row in data.get("subdomain_rrsets") or []:
            name = str(row.get("rrname") or "").lower().rstrip(".")
            if str(row.get("rrtype") or "").upper() in ("A", "AAAA") and name != apex and name.endswith("." + apex) \
                    and not name.startswith("*."):
                latest[name] = max(latest.get(name, ""), str(row.get("last_seen") or ""))
        ordered = sorted(latest, key=lambda n: latest[n], reverse=True)
        for name in data.get("subdomains") or []:
            name = str(name).lower().rstrip(".")
            if name not in latest and name != apex and name.endswith("." + apex) and not name.startswith("*."):
                ordered.append(name)
        return ordered[:cap], None, len(ordered)

    def _comove_row(self, name: str, role: str, fresh: bool) -> dict[str, Any]:
        from stealthops.service import _SUBCALL
        token = _SUBCALL.set(True)
        try:
            pdns = self.dns_history(name, scope="name", rrtype="A,AAAA", rrset_limit=COMOVE_RRSET_LIMIT,
                                    fresh=fresh)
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
        for p, r in results.items():   # partial answers: some queries failed (e.g. the A query timed out)
            if not isinstance(r, dict):
                continue
            part = (r.get("partial_errors") or {}).get("error")
            data = r.get("data") if isinstance(r.get("data"), dict) else {}
            part = part or next((str(v) for k, v in data.items() if k.endswith("_error") and v), None)
            if part:
                errors.setdefault(p, f"partial: {str(part)[:120]}")
        if errors:
            row["errors"] = errors
        rows_found = address_rows(results, name)
        row["address_rows"] = rows_found
        limit_hit = any("limited to" in str(w) or "maximum of" in str(w) for w in pdns.get("warnings") or [])
        if not row["arrivals"] and errors:
            row["status"] = "lookup_failed"
            row["note"] = "passive DNS failed or answered in part for this name: rerun it (failures are not cached)"
        elif not row["arrivals"] and pdns.get("summary"):
            row["status"] = "not_parsed"
            row["note"] = ("passive DNS answered but its rows were summarized to counts before comove read them: "
                           "a bug, please report it")
        elif not row["arrivals"] and rows_found:
            row["status"] = "not_parsed"
            row["note"] = (f"{rows_found} A/AAAA rows found but no dated address read from them: a parsing gap, "
                           "please report it")
        elif not row["arrivals"]:
            row["status"] = "no_history"
            row["note"] = "no A/AAAA history (a CNAME-only name moves with its target: compare the targets)"
        else:
            row["status"] = "partial" if errors else "ok"
            if errors:
                row["note"] = "some passive DNS queries failed: addresses may be missing; rerun this name"
            elif limit_hit:
                row["note"] = "passive DNS row limit reached: older addresses may be missing"
        return row


def comove_extras(job: dict[str, Any], page: list[dict[str, Any]]) -> dict[str, Any]:
    """bulk_status additions for a comove job."""
    rows = [job["rows"][n] for n in job["order"] if n in job["rows"]]
    out = analyze(rows, job["window_hours"], job.get("min_shared", 2))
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
    out["clusters"] = [{"members": members(c["names"]), "name_count": c["name_count"],
                        "weakest_link": c.get("weakest_link"),
                        "period": f"{(c.get('first_event') or '')[:10]} .. {(c.get('last_event') or '')[:10]}",
                        **({"bridges": ", ".join(c["bridge_names"])} if c.get("bridge_names") else {}), **c}
                       for c in out["clusters"]]
    pairs = out["pairs"]
    out["pairs"] = [{"pair": " + ".join(p["names"]), "shared_moves": p["shared_moves"],
                     "distinct_ips": p["distinct_ips"],
                     "period": f"{p['first_shared'][:10]} .. {p['last_shared'][:10]}", **p} for p in pairs[:50]]
    if len(pairs) > 50:
        out["pairs_total"] = len(pairs)
    if job["status"] == "done":
        cells = sensitivity(rows, job["window_hours"])
        out["sensitivity"] = sensitivity_table(cells)
        out["sensitivity_cells"] = cells
        out["sensitivity_note"] = ("same arrivals re-grouped: a cluster that keeps its size as window shrinks and "
                                   "min_shared grows is stable; controls_joining > 0 means that setting links "
                                   "unrelated names. Re-run with comove(job_id=..., window_hours=, min_shared=).")
    rerun = [r["target"] for r in rows if r.get("status") in ("lookup_failed", "partial")]
    if rerun:
        out["rerun_names"] = rerun
        out["rerun_note"] = "passive DNS failed for these names: run them again (failures are not cached)"
    unparsed = [r["target"] for r in rows if r.get("status") == "not_parsed"]
    if unparsed:
        out["not_parsed_names"] = unparsed
    out["shared_ips_apart"] = [{"ip": a["ip"], "members": members(a["names"]),
                                "not_together": members(a["not_in_any_event"]), **a} for a in out["shared_ips_apart"]]
    if out.get("control_summary"):
        out["control_note"] = out["control_summary"]["note"]
    out["window_hours"] = job["window_hours"]
    out["min_shared"] = job.get("min_shared", 2)
    if job.get("reanalysis_of"):
        out["reanalysis_of"] = job["reanalysis_of"]
    out["method_note"] = METHOD_NOTE
    out["event_counts"] = {"coordinated": sum(1 for e in out["events"] if e["strength"] == "coordinated"),
                           "weak": sum(1 for e in out["events"] if e["strength"] == "weak")}
    if out["control_summary"] is None:
        out.pop("control_summary")
    return out


def _parallel_map(fn: Any, items: list[Any], workers: int = 4) -> list[Any]:
    from concurrent.futures import ThreadPoolExecutor
    import contextvars
    if len(items) <= 1:
        return [fn(i) for i in items]
    with ThreadPoolExecutor(max_workers=min(workers, len(items))) as pool:
        return list(pool.map(lambda i: contextvars.copy_context().run(fn, i), items))
