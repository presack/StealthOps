"""registration_batches: which domains were set up together.

Actors register infrastructure in batches: same day(s), same registrar, same name-server pair.  For each
domain this job reads the WHOIS history (VirusTotal, via whois_history's cached view), the earliest
passive-DNS sighting (dns_history: DNSDB or the free fallback, a stand-in when WHOIS has no creation
date), and, per shared name-server pair, how many domains share that pair in passive DNS (a pair used
by thousands of customers says little).  Grades per domain, best over its siblings:

  batch             same NS pair + same registrar while on it + created within window_days
  dns_timing_batch  same NS pair + registrar same or unknown + no creation date on one side, but first
                    seen in DNS within window_days (weaker: DNS sighting is not registration)
  same_registrar    same NS pair + same registrar, dates apart
  pair_only         same NS pair only
  none              no other domain in the job shares the pair
"""
from __future__ import annotations

import threading
import time
import uuid
from datetime import date
from typing import Any

from stealthops import budget, cache, entities as ent, whois_history as wh
from stealthops.utils import refang
from stealthops.service._common import BULK_KEEP_JOBS, _host, _utcnow

BATCH_MAX_DOMAINS = 100
GRADES = ("none", "pair_only", "same_registrar", "dns_timing_batch", "batch")
GRADE_NOTE = ("batch = same NS pair + same registrar while on it + created within window_days; "
              "dns_timing_batch = as batch but one creation date missing, first DNS sighting within the window "
              "instead; same_registrar = same pair and registrar, dates apart; pair_only = shared pair only. "
              "A shared pair is weak alone when many domains use it (pair_domain_count / pair_small); a batch "
              "grade on a small pair is the strongest registration-side link this tool gives, still a lead")


def _day(value: Any) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10]) if value else None
    except ValueError:
        return None


def _pair_key(name_servers: list[str]) -> tuple[str, ...]:
    return tuple(sorted({str(n).lower().rstrip(".") for n in name_servers or [] if n}))


def _rows_with_first_seen(node: Any, out: list[str]) -> None:
    """Every first_seen on a passive-DNS row anywhere in a dns_history result."""
    if isinstance(node, dict):
        if node.get("rrtype") and node.get("first_seen"):
            out.append(str(node["first_seen"]))
        for value in node.values():
            _rows_with_first_seen(value, out)
    elif isinstance(node, list):
        for value in node:
            _rows_with_first_seen(value, out)


def _ns_from_pdns(results: dict[str, Any], domain: str, window: int = 3) -> tuple[list[str], str | None]:
    """The NS pair a domain was first delegated to, from a dns_history result: the earliest-seen
    NS rrset of the name itself (DNSDB rows carry the whole rrset in rdata; Mnemonic has one
    row per name server, so every NS first seen within `window` days of the earliest counts)."""
    rows: list[tuple[str, list[str]]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if str(node.get("rrtype") or "").upper() == "NS" and node.get("first_seen"):
                name = str(node.get("rrname") or node.get("query") or "").lower().rstrip(".")
                if name == domain:
                    values = node.get("rdata") if isinstance(node.get("rdata"), list) else [node.get("answer")]
                    ns = [str(v).lower().rstrip(".") for v in values if v]
                    if ns:
                        rows.append((str(node["first_seen"]), ns))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(results)
    if not rows:
        return [], None
    rows.sort(key=lambda r: r[0])
    first, first_ns = rows[0]
    if len(first_ns) > 1:          # a whole rrset (DNSDB)
        return list(_pair_key(first_ns)), first[:10]
    start = _day(first)
    ns = [n for seen, values in rows if len(values) == 1
          and (seen == first or (start and _day(seen) and (_day(seen) - start).days <= window)) for n in values]
    return list(_pair_key(ns)), first[:10]


def _registration(view: dict[str, Any]) -> dict[str, Any]:
    """Registration facts from a whois_history view: creation, NS pair at registration, registrar
    while on that pair, re-registration."""
    summary = view.get("summary") or {}
    periods = view.get("periods") or []
    created = summary.get("created")
    # the NS of the first period of the current registration; current NS when no period has it
    reg_periods = [p for p in periods if p.get("created") == created and p.get("name_servers")] if created else []
    ns = list((reg_periods[0] if reg_periods else {}).get("name_servers") or summary.get("current_name_servers") or [])
    pair = _pair_key(ns)
    registrar, iana = None, None
    if pair:
        windows = wh.registrars_on_ns(reg_periods or periods, list(pair))
        if windows:
            registrar, iana = windows[0].get("registrar"), windows[0].get("iana_id")
    if not registrar:
        registrar = (summary.get("registrar_at_creation") or {}).get("registrar") or summary.get("current_registrar")
    return {"created": created, "name_servers": list(pair), "registrar": registrar, "iana_id": iana,
            "re_registered": bool(summary.get("re_registered")), "snapshots": summary.get("snapshots", 0),
            "name_servers_now": summary.get("current_name_servers") or []}


RE_REG_DNS_DAYS = 90


def _mark_likely_re_registration(row: dict[str, Any]) -> None:
    """Passive DNS older than the creation date by more than RE_REG_DNS_DAYS: an earlier registration
    the WHOIS history doesn't show (one snapshot, or history that starts at the current owner)."""
    created, seen = _day(row.get("created")), _day(row.get("dns_first_seen"))
    if row.get("re_registered") or not (created and seen) or (created - seen).days <= RE_REG_DNS_DAYS:
        return
    row["re_registered_likely"] = True
    row["re_registered_basis"] = (f"passive DNS saw the name {(created - seen).days} days before the current "
                                  "creation date: an earlier registration the WHOIS history doesn't show")


def _compare(a: dict[str, Any], b: dict[str, Any], window: int) -> dict[str, Any]:
    """Grade one pair of rows that share an NS pair."""
    ra, rb = a.get("iana_id") or a.get("registrar"), b.get("iana_id") or b.get("registrar")
    same_reg = bool(ra and rb and str(ra) == str(rb))
    reg_unknown = not (ra and rb)
    ca, cb = _day(a.get("created")), _day(b.get("created"))
    da, db = _day(a.get("dns_first_seen")), _day(b.get("dns_first_seen"))
    out: dict[str, Any] = {"domain": b["target"], "same_registrar": same_reg}
    if ca and cb:
        out["created_days_apart"] = abs((ca - cb).days)
    if da and db:
        out["dns_first_seen_days_apart"] = abs((da - db).days)
    if same_reg and out.get("created_days_apart", window + 1) <= window:
        grade = "batch"
    elif (not (ca and cb)) and (same_reg or reg_unknown) and out.get("dns_first_seen_days_apart", window + 1) <= window:
        grade = "dns_timing_batch"
    elif same_reg:
        grade = "same_registrar"
    else:
        grade = "pair_only"
    out["grade"] = grade
    if b.get("re_registered"):
        out["re_registered"] = True
    if b.get("re_registered_likely"):
        out["re_registered_likely"] = True
    if "dns_first_seen_days_apart" in out and (a.get("re_registered_likely") or b.get("re_registered_likely")):
        out["dns_timing_note"] = ("a domain here was likely registered before: its first DNS sighting belongs to "
                                  "an earlier owner, so the DNS timing gap says nothing about this registration")
    return out


def grade_rows(rows: list[dict[str, Any]], window: int, pair_sizes: dict[tuple[str, ...], dict[str, Any]],
               small_pair_max: int) -> dict[str, Any]:
    """Grades + batches (groups joined by batch / dns_timing_batch) for finished rows."""
    by_pair: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for r in rows:
        key = _pair_key(r.get("name_servers") or [])
        if key:
            by_pair.setdefault(key, []).append(r)
    graded: dict[str, dict[str, Any]] = {}
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            x = parent[x]
        return x

    for key, members in by_pair.items():
        for r in members:
            sibs = [_compare(r, o, window) for o in members if o is not r]
            sibs.sort(key=lambda s: (-GRADES.index(s["grade"]), s.get("created_days_apart", 10**6)))
            best = sibs[0]["grade"] if sibs else "none"
            graded[r["target"]] = {"grade": best, "siblings": sibs[:20], "sibling_count": len(sibs)}
            for s in sibs:
                if s["grade"] in ("batch", "dns_timing_batch"):
                    parent[find(r["target"])] = find(s["domain"])
    for r in rows:
        g = graded.get(r["target"]) or {"grade": "none", "siblings": [], "sibling_count": 0}
        size = pair_sizes.get(_pair_key(r.get("name_servers") or []))
        if size:
            g = {**g, **{k: v for k, v in size.items() if k in ("pair_domain_count", "pair_domain_count_at_least",
                                                                 "pair_count_complete",
                                                                 "pair_small", "pair_note")}}
        graded[r["target"]] = g
    groups: dict[str, list[str]] = {}
    for d in parent:
        groups.setdefault(find(d), []).append(d)
    row_by = {r["target"]: r for r in rows}
    batches = []
    for members in groups.values():
        if len(members) < 2:
            continue
        members.sort()
        created = sorted(c for c in (row_by[m].get("created") for m in members) if c)
        dns = sorted(c for c in (row_by[m].get("dns_first_seen") for m in members) if c)
        key = _pair_key(row_by[members[0]].get("name_servers") or [])
        grades = {graded[m]["grade"] for m in members}
        item: dict[str, Any] = {
            "domains": members, "domain_count": len(members), "name_servers": list(key),
            "registrars": sorted({str(row_by[m].get("registrar")) for m in members if row_by[m].get("registrar")}),
            "grade": "batch" if "batch" in grades else "dns_timing_batch",
            "created_from": created[0][:10] if created else None, "created_to": created[-1][:10] if created else None,
            "dns_first_seen_from": dns[0][:10] if dns else None, "dns_first_seen_to": dns[-1][:10] if dns else None,
            "known_members": [m for m in members if row_by[m].get("role") == "known"],
            "re_registered": [m for m in members if row_by[m].get("re_registered")],
            "re_registered_likely": [m for m in members if row_by[m].get("re_registered_likely")],
        }
        size = pair_sizes.get(key) or {}
        if size:
            item["pair_domain_count"] = size.get("pair_domain_count")
            item["pair_small"] = size.get("pair_small")
        batches.append({k: v for k, v in item.items() if v not in (None, [])})
    batches.sort(key=lambda b: (b["grade"] != "batch", not b.get("pair_small", False), -b["domain_count"]))
    return {"grades": graded, "batches": batches, "small_pair_max": small_pair_max}


class RegistrationBatchMixin:
    def registration_batches(self, domains: list[str] | str, known: list[str] | str | None = None,
                             window_days: int = 3, small_pair_max: int = 50, pair_check: bool = True,
                             on_budget: str = "refuse", max_pages: int = 1, wait_seconds: float = 20.0,
                             fresh: bool = False) -> dict[str, Any]:
        """Group domains registered together (background job; poll with bulk_status).  domains = the
        candidates; known = domains already tied to the actor (graded against too, marked role known).
        window_days = how close creation (or first-DNS) dates must be; small_pair_max = a pair shared by
        at most this many domains in passive DNS counts as small (pair_check=False skips that lookup)."""
        def run() -> dict[str, Any]:
            self._refresh_keys()
            from stealthops.service.whois_history_tools import (
                BULK_MAX_PAGES, WHOIS_HISTORY_SCOPE, WHOIS_HISTORY_TTL, _registrable)

            def parse(value: Any) -> list[str]:
                raw = value.replace(",", "\n").split() if isinstance(value, str) else list(value or [])
                return [_host(refang(str(d).strip())) for d in raw if str(d).strip()]
            warnings: list[str] = []
            roles: dict[str, str] = {}
            for role, hosts in (("known", parse(known)), ("candidate", parse(domains))):
                for host in hosts:
                    if ent.classify(host) != "domain":
                        warnings.append(f"not a domain, skipped: {host[:80]}")
                        continue
                    reg, _ = _registrable(host)
                    if reg != host:
                        warnings.append(f"{host} -> {reg} (registration is per registered domain)")
                    roles.setdefault(reg, role)   # known first: a domain in both lists stays known
            order = list(roles)
            if len(order) < 2:
                return self._envelope("registration_batches", None, error="give at least two domains (domains + known)")
            if len(order) > BATCH_MAX_DOMAINS:
                return self._envelope("registration_batches", None,
                                      error=f"at most {BATCH_MAX_DOMAINS} domains per job (got {len(order)})")
            mode = str(on_budget or "refuse").lower()
            if mode not in ("refuse", "trim"):
                return self._envelope("registration_batches", None, error="on_budget must be 'refuse' or 'trim'")
            reason = self._skip_reason("virustotal", "domain")
            if reason:
                return self._envelope("registration_batches", None, error=reason)
            window = max(0, min(int(window_days if window_days is not None else 3), 60))
            small_max = max(1, min(int(small_pair_max or 50), 5000))
            pages = max(1, min(int(max_pages or 1), BULK_MAX_PAGES))
            uncached = [d for d in order if fresh or not cache.get(f"{d}\x1f40\x1f", WHOIS_HISTORY_SCOPE,
                                                                   ttl=WHOIS_HISTORY_TTL)]
            self._sync_vt_budget()
            remaining = (budget.snapshot("virustotal").get("remaining") or {}) if self.enforce_budgets else {}
            left = [v for w, v in remaining.items() if w in ("day", "month")]
            budget_left = min(left) if left else None
            needed = len(uncached)
            plan = {"virustotal": {"targets": len(order), "calls_needed": needed, "calls_needed_max": needed * pages,
                                   "budget_left": budget_left, "fits": budget_left is None or needed <= budget_left},
                    "passive_dns": {"calls_needed_max": len(order) + (2 * len(order) if pair_check else 0),
                                    "note": "dns_history per domain + one reverse NS lookup per name in each shared "
                                            "pair (pair_check); DNSDB budget, or the free fallback without a key"}}
            skip: set[str] = set()
            trimmed: dict[str, int] = {}
            if not plan["virustotal"]["fits"]:
                if mode == "refuse":
                    return self._envelope(
                        "registration_batches", None, error="budget_insufficient", plan=plan,
                        warnings=warnings + [f"virustotal: needs {needed} uncached calls, {budget_left} left; nothing "
                                             "was run: shorten the list or pass on_budget='trim'"],
                        quota={"virustotal": budget.snapshot("virustotal")})
                skip = set(uncached[budget_left or 0:])
                trimmed["virustotal"] = len(skip)
                warnings.append(f"virustotal: budget allows {budget_left} of {needed} uncached domains; {len(skip)} "
                                "graded on passive DNS only (rows marked trimmed)")
            job_id = uuid.uuid4().hex[:12]
            job: dict[str, Any] = {
                "id": job_id, "kind": "registration_batches", "status": "running", "total": len(order), "done": 0,
                "started": time.monotonic(), "started_at": _utcnow(), "finished_at": None, "rows": {},
                "entities": {}, "order": order, "plan": plan, "skipped": [], "warnings": warnings,
                "trimmed": trimmed, "lock": threading.Lock(), "window_days": window, "small_pair_max": small_max,
                "pair_sizes": {},
            }
            with self._bulk_lock:
                for old in [k for k, j in self._bulk_jobs.items() if j["status"] == "done"][:-BULK_KEEP_JOBS]:
                    self._bulk_jobs.pop(old, None)
                self._bulk_jobs[job_id] = job

            def worker() -> None:
                for d in order:
                    try:
                        row = self._batch_row(d, roles[d], pages, fresh, d in skip)
                    except Exception as exc:  # one bad domain never sinks the job
                        row = {"target": d, "type": "domain", "role": roles[d], "errors": {"job": type(exc).__name__}}
                    with job["lock"]:
                        job["rows"][d] = row
                        job["done"] += 1
                if pair_check:
                    counts: dict[tuple[str, ...], int] = {}
                    for r in job["rows"].values():
                        key = _pair_key(r.get("name_servers") or [])
                        if key:
                            counts[key] = counts.get(key, 0) + 1
                    for key, n in counts.items():
                        if n < 2 or len(key) > 4:
                            continue
                        try:
                            size = self._pair_size(key, small_max)
                        except Exception as exc:
                            size = {"pair_note": f"pair size unavailable: {type(exc).__name__}"}
                        with job["lock"]:
                            job["pair_sizes"][key] = size
                with job["lock"]:
                    job["status"] = "done"
                    job["finished_at"] = _utcnow()

            thread = threading.Thread(target=worker, name=f"batches-{job_id}", daemon=True)
            thread.start()
            thread.join(max(0.0, min(float(wait_seconds or 0), 120.0)))
            return self.bulk_status(job_id, _tool="registration_batches")
        return self._safe("registration_batches", None, run)

    def _batch_row(self, domain: str, role: str, pages: int, fresh: bool, trimmed: bool) -> dict[str, Any]:
        row: dict[str, Any] = {"target": domain, "type": "domain", "role": role}
        errors: dict[str, str] = {}
        if trimmed:
            row["trimmed"] = ["virustotal"]
        else:
            view: dict[str, Any] = {}
            for _attempt in range(4):  # wait out a per-minute window instead of failing the row
                if self.enforce_budgets:
                    budget.wait_for_minute("virustotal", 65.0)
                view = self._whois_history_view(domain, 40, None, pages, fresh)
                if not (str(view.get("error") or "").startswith("budget_exhausted")
                        and view.get("error_window") == "minute"):
                    break
            if view.get("error"):
                errors["virustotal"] = str(view["error"])[:120]
            row.update(_registration(view))
            if view.get("next_cursor"):
                row["more_history"] = True
        from stealthops.service import _SUBCALL
        token = _SUBCALL.set(True)
        try:
            pdns = self.dns_history(domain, scope="name", fresh=fresh)
        finally:
            _SUBCALL.reset(token)
        seen: list[str] = []
        _rows_with_first_seen(pdns.get("results") or {}, seen)
        if not row.get("name_servers") and not trimmed:
            ns, ns_seen = _ns_from_pdns(pdns.get("results") or {}, domain)
            if ns:
                row["name_servers"] = ns
                row["ns_source"] = f"passive DNS (first NS rrset, seen {ns_seen})"
                row["note"] = ("no name servers in the VirusTotal WHOIS history (usual for ccTLDs such as .de): NS "
                               "pair from passive DNS" + ("; no creation date, so graded on DNS timing"
                                                          if not row.get("created") else ""))
        if seen:
            row["dns_first_seen"] = min(seen)[:10]
            row["dns_source"] = ", ".join(sorted(p for p, r in (pdns.get("results") or {}).items()
                                                 if isinstance(r, dict) and r.get("ok")))
        elif pdns.get("error"):
            errors["passive_dns"] = str(pdns["error"])[:120]
        _mark_likely_re_registration(row)
        if errors:
            row["errors"] = errors
        if not row.get("created") and not row.get("dns_first_seen"):
            row["note"] = "no creation date and no passive-DNS sighting: graded on NS pair / registrar only"
        if not row.get("name_servers"):
            row["note"] = ("no name servers from the WHOIS history or passive DNS: can't be grouped with other "
                           "domains (grade none)")
        return {k: v for k, v in row.items() if v not in (None, [], {}) or k == "snapshots"}

    def _pair_size(self, pair: tuple[str, ...], small_max: int) -> dict[str, Any]:
        """How many domains share this NS pair in passive DNS (reverse_lookup intersection)."""
        from stealthops.service import _SUBCALL
        token = _SUBCALL.set(True)
        try:
            out = self.reverse_lookup("ns", list(pair), limit=1, max_results=max(500, small_max * 4))
        finally:
            _SUBCALL.reset(token)
        if out.get("error"):
            return {"pair_note": f"pair size unavailable: {str(out['error'])[:100]}"}
        count = out.get("domain_count")
        complete = bool(out.get("complete", True))
        size: dict[str, Any] = {"pair_domain_count": count, "pair_count_complete": complete}
        if count is not None and complete:
            size["pair_small"] = count <= small_max
        elif count is not None and count > small_max:
            size["pair_small"] = False
        if not complete and size.get("pair_small") is None:
            # A cut-off count is a lower bound, never a size: 0 here means "unknown", not "empty".
            size["pair_domain_count"] = None
            size["pair_small"] = None
            if count:
                size["pair_domain_count_at_least"] = count
        if size.get("pair_small") is False:
            size["pair_note"] = (f"{count}{'+' if not complete else ''} domains share this NS pair in passive DNS: "
                                 "a pair match alone says little")
        elif size.get("pair_small") is None:
            size["pair_note"] = ("pair size unknown: a name server hit the passive-DNS row limit, so the shared "
                                 "count is only a lower bound; treat the pair as not small (big DNS hosts such "
                                 "as Cloudflare reuse pairs across many accounts)")
        return size


def _first(d: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return {**{k: d[k] for k in keys if k in d}, **{k: v for k, v in d.items() if k not in keys}}


def batch_extras(job: dict[str, Any], page: list[dict[str, Any]]) -> dict[str, Any]:
    """bulk_status additions for a registration_batches job: grades on page rows (in place) + batches."""
    rows = [job["rows"][d] for d in job["order"] if d in job["rows"]]
    # page is a list of copies the caller renders: replace items in place
    graded = grade_rows(rows, job["window_days"], job.get("pair_sizes") or {}, job["small_pair_max"])
    for i, r in enumerate(page):   # most useful fields first: the console shows a row's first fields
        r.update(graded["grades"].get(r["target"]) or {})
        page[i] = _first(r, ("target", "grade", "created", "dns_first_seen", "registrar", "pair_small", "role"))
    graded["batches"] = [_first({**b, "members": ", ".join(b["domains"][:12]) + (" ..." if len(b["domains"]) > 12 else "")},
                                ("grade", "members", "created_from", "created_to", "pair_small", "domain_count"))
                         for b in graded["batches"]]
    counts: dict[str, int] = {}
    for g in graded["grades"].values():
        counts[g["grade"]] = counts.get(g["grade"], 0) + 1
    return {"window_days": job["window_days"], "small_pair_max": job["small_pair_max"],
            "grade_counts": counts, "batches": graded["batches"], "grade_note": GRADE_NOTE,
            "re_registered": [r["target"] for r in rows if r.get("re_registered")],
            "re_registered_likely": [r["target"] for r in rows if r.get("re_registered_likely")],
            "ns_from_passive_dns": [r["target"] for r in rows if r.get("ns_source")],
            "no_name_servers": [r["target"] for r in rows if not r.get("name_servers")]}
