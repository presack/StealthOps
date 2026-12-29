"""ns_comove: which domains left one nameserver set and arrived on another at about the same time?

Sharing a Cloudflare NS pair says little (Cloudflare reuses pairs across many accounts).  Domains that
MOVE from the same old pair to the same new pair within hours of each other are stronger evidence:
that usually means one account was re-created or its zones were moved together.

Four DNSDB rdata searches answer it without per-domain calls:
  arrivals   = domains whose NS record with each new-pair host was FIRST seen inside the arrival
               window (time_first_after / time_first_before), intersected across the pair;
  departures = domains whose NS record with each old-pair host was LAST seen inside the (wider)
               departure window (time_last_after / time_last_before), intersected across the pair;
  movers     = in both.
Controls are the same search in the neighbouring windows of the same length before and after: if the
same move happens about as often there, the move is routine churn, not one event.

Passive-DNS first / last seen are sensor sightings, not change times: a quiet domain can be seen hours
late on the new pair, and caching resolvers keep answering with the old pair for a while.  Hence the
wider departure window and "seen within", never "changed at".
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from stealthops import budget, entities as ent, pivots
from stealthops.utils import refang

NS_COMOVE_MAX_WINDOW_HOURS = 168
NS_COMOVE_MAX_VERIFY = 25
NS_COMOVE_ROWS = 10000
METHOD_NOTE = ("arrived = earliest DNSDB first-seen of the domain's NS record with a new-pair host; left = latest "
               "last-seen with an old-pair host. Both are sensor sightings, not change times: arrivals can be "
               "seen hours late, and caching resolvers keep the old pair visible after the move (left after "
               "arrived is normal). Controls = the same move searched in the neighbouring windows of equal "
               "length. Sharing a pair is weak; several domains making the same pair-to-pair move inside one "
               "window is the signal.")


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: Any) -> datetime | None:
    try:
        return datetime.strptime(str(value)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _hours(a: Any, b: Any) -> float | None:
    da, db = _parse_ts(a), _parse_ts(b)
    if not da or not db:
        return None
    return round((db - da).total_seconds() / 3600, 1)


def ns_rrsets(results: Any, domain: str) -> list[dict[str, Any]]:
    """NS rrsets of the name itself from a dns_history result: [{ns (sorted), first_seen, last_seen}]."""
    out: dict[tuple[str, ...], dict[str, Any]] = {}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if str(node.get("rrtype") or "").upper() == "NS" and (node.get("first_seen") or node.get("last_seen")):
                name = str(node.get("rrname") or node.get("query") or "").lower().rstrip(".")
                if name == domain:
                    values = node.get("rdata") if isinstance(node.get("rdata"), list) else [node.get("answer")]
                    ns = tuple(sorted({str(v).lower().rstrip(".") for v in values if v}))
                    if ns:
                        item = out.setdefault(ns, {"ns": list(ns), "first_seen": None, "last_seen": None})
                        f, last = node.get("first_seen"), node.get("last_seen")
                        if f and (not item["first_seen"] or str(f) < item["first_seen"]):
                            item["first_seen"] = str(f)
                        if last and (not item["last_seen"] or str(last) > item["last_seen"]):
                            item["last_seen"] = str(last)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(results)
    return sorted(out.values(), key=lambda r: str(r.get("first_seen") or ""))


def verify_move(rrsets: list[dict[str, Any]], from_pair: list[str], to_pair: list[str]) -> dict[str, Any]:
    """Was the rrset seen just before the new pair exactly the old pair?"""
    to_set, from_set = set(to_pair), set(from_pair)
    new = [r for r in rrsets if set(r["ns"]) == to_set]
    if not new:
        return {"verified": None, "basis": "no NS rrset equal to the new pair in the name's own history"}
    arrived = new[0]["first_seen"] or ""
    before = [r for r in rrsets if r is not new[0] and set(r["ns"]) != to_set
              and str(r.get("first_seen") or "") < arrived]
    if not before:
        return {"verified": None, "basis": "no NS rrset seen before the new pair"}
    prev = max(before, key=lambda r: str(r.get("last_seen") or ""))
    out: dict[str, Any] = {"previous_ns": prev["ns"], "previous_last_seen": prev.get("last_seen")}
    if set(prev["ns"]) == from_set:
        out.update(verified=True, basis="the NS rrset seen last before the new pair is the old pair")
    else:
        out.update(verified=False, basis="another NS set came between (or the old pair is only part of it)")
    return out


class NsComoveMixin:
    def ns_comove(self, from_pair: str | list[str], to_pair: str | list[str], around: str,
                  window_hours: float = 24, departure_hours: float | None = None, controls: bool = True,
                  verify: int = 0, max_results: int = NS_COMOVE_ROWS, limit: int = 50, offset: int = 0,
                  defang: bool = False, fresh: bool = False) -> dict[str, Any]:
        """Domains that left NS set `from_pair` and arrived on `to_pair` within window_hours of `around`."""
        tool = "ns_comove"

        def run() -> dict[str, Any]:
            def hosts(value: Any, label: str) -> list[str] | str:
                raw = refang(value) if isinstance(value, str) else [refang(str(v)) for v in value or []]
                names = pivots.split_hosts(raw)
                if not names or len(names) > 4:
                    return f"{label}: give 1-4 name server host names"
                for h in names:
                    if ent.classify(h) != "domain":
                        return f"{label}: not a host name: {h}"
                return sorted({h.lower().rstrip(".") for h in names})
            old, new = hosts(from_pair, "from_pair"), hosts(to_pair, "to_pair")
            for v in (old, new):
                if isinstance(v, str):
                    return self._envelope(tool, None, error=v)
            if set(old) == set(new):
                return self._envelope(tool, None, error="from_pair and to_pair are the same set")
            label = f"{', '.join(old)} -> {', '.join(new)}"
            try:
                center = self._since_epoch(around, "around")
            except ValueError as exc:
                return self._envelope(tool, label, error=str(exc))
            if not center:
                return self._envelope(tool, label, error="around is required (YYYY-MM-DD or YYYY-MM-DDTHH:MMZ)")
            try:
                w = float(window_hours)
                dw = float(departure_hours) if departure_hours not in (None, "") else max(w * 2, 48.0)
                n_verify = max(0, min(int(verify or 0), NS_COMOVE_MAX_VERIFY))
            except (TypeError, ValueError):
                return self._envelope(tool, label, error="window_hours / departure_hours / verify must be numbers")
            if not (0 < w <= NS_COMOVE_MAX_WINDOW_HOURS) or not (0 < dw <= NS_COMOVE_MAX_WINDOW_HOURS * 2):
                return self._envelope(tool, label, error=f"window_hours must be 1-{NS_COMOVE_MAX_WINDOW_HOURS}, "
                                                         f"departure_hours 1-{NS_COMOVE_MAX_WINDOW_HOURS * 2}")
            self._refresh_keys()
            if self._skip_reason("dnsdb", "domain"):
                return self._envelope(tool, label, error="no_source_available",
                                      skipped=[{"provider": "dnsdb", "reason": self._skip_reason("dnsdb", "domain")}])
            cap_rows = max(1, min(int(max_results or NS_COMOVE_ROWS), 10000))
            warnings: list[str] = []
            if len(old) == 1 or len(new) == 1:
                warnings.append("a single name server host matches far more domains than a pair; give the whole set")
            errors: list[str] = []
            limit_hits: list[str] = []
            calls = {"n": 0}

            def search(host: str, **window: int) -> dict[str, dict[str, Any]]:
                first_since = window.pop("time_first_after", None)
                since = window.pop("time_last_after", None)
                payload, _ = self._pivot_one("dnsdb", "ns", host, cap_rows, since, fresh, first_since, window)
                calls["n"] += 1
                if payload.get("error"):
                    errors.append(f"{host}: {payload['error']}")
                    return {}
                if payload.get("limit_hit"):
                    limit_hits.append(host)
                return {r["domain"]: r for r in payload.get("domains") or []}

            def moves(mid: int) -> tuple[list[dict[str, Any]], int, int]:
                a_lo, a_hi = int(mid - w * 3600), int(mid + w * 3600)
                d_lo, d_hi = int(mid - dw * 3600), int(mid + dw * 3600)
                arr = [search(h, time_first_after=a_lo, time_first_before=a_hi) for h in new]
                dep = [search(h, time_last_after=d_lo, time_last_before=d_hi) for h in old]
                arrived = set.intersection(*(set(a) for a in arr)) if arr else set()
                departed = set.intersection(*(set(d) for d in dep)) if dep else set()
                rows = []
                for name in sorted(arrived & departed):
                    first = min(str(a[name].get("first_seen") or "") for a in arr) or None
                    left = max(str(d[name].get("last_seen") or "") for d in dep) or None
                    rows.append({"domain": name, "arrived": first, "left": left,
                                 "overlap_hours": _hours(first, left)})
                rows.sort(key=lambda r: str(r.get("arrived") or ""))
                return rows, len(arrived), len(departed)

            movers, arrived_n, departed_n = moves(center)
            if errors and not movers and not arrived_n:
                return self._envelope(tool, label, error="; ".join(errors)[:300],
                                      quota={"dnsdb": budget.snapshot("dnsdb")})
            baseline: dict[str, Any] | None = None
            if controls:
                before, _, _ = moves(int(center - 2 * w * 3600))
                after, _, _ = moves(int(center + 2 * w * 3600))
                baseline = {"windows": [
                    {"from": _iso(int(center - 3 * w * 3600)), "to": _iso(int(center - w * 3600)),
                     "movers": len(before), "examples": [r["domain"] for r in before[:5]]},
                    {"from": _iso(int(center + w * 3600)), "to": _iso(int(center + 3 * w * 3600)),
                     "movers": len(after), "examples": [r["domain"] for r in after[:5]]}]}
                baseline["average_movers"] = round((len(before) + len(after)) / 2, 1)
            # strength
            reasons: list[str] = []
            if len(movers) >= 2:
                strength = "coordinated"
                if baseline and baseline["average_movers"] * 2 > len(movers):
                    strength = "weak"
                    reasons.append(f"the same move happens about as often in the neighbouring windows "
                                   f"(average {baseline['average_movers']} vs {len(movers)}): routine churn")
                if limit_hits:
                    reasons.append("a search hit the row limit: the counts are lower bounds")
            elif len(movers) == 1:
                strength = "single"
                reasons.append("one domain made the move: nothing to correlate it with")
            else:
                strength = "none"
            spread = _hours(movers[0]["arrived"], movers[-1]["arrived"]) if len(movers) > 1 else None
            # optional per-domain check of the name's own NS history
            if n_verify and movers:
                from stealthops.service import _SUBCALL
                for row in movers[:n_verify]:
                    token = _SUBCALL.set(True)
                    try:
                        pdns = self.dns_history(row["domain"], scope="name", rrtype="NS", fresh=fresh)
                    finally:
                        _SUBCALL.reset(token)
                    if pdns.get("error"):
                        row["verified"], row["verify_error"] = None, str(pdns["error"])[:120]
                        continue
                    row.update(verify_move(ns_rrsets(pdns.get("results") or {}, row["domain"]), old, new))
                if len(movers) > n_verify:
                    warnings.append(f"verified the first {n_verify} of {len(movers)} movers (verify=N, at most "
                                    f"{NS_COMOVE_MAX_VERIFY})")
            if limit_hits:
                warnings.insert(0, "INCOMPLETE: " + ", ".join(sorted(set(limit_hits))) + f" hit {cap_rows} rows "
                                "inside the window; narrow window_hours / departure_hours")
            for e in errors:
                warnings.append(f"dnsdb {e}")
            if strength == "coordinated":
                warnings.append(f"{len(movers)} domains moved {label} inside ±{w:g} h: one account's change "
                                "is the likely reason; corroborate with registration, hosting or content")
            relation = f"moved NS {label} around {_iso(center)}"
            entities = [ent._entity("domain", r["domain"], "dnsdb", relation,
                                    first_seen=r.get("arrived"), last_seen=r.get("left")) for r in movers]
            for item in entities:
                item["weak_alone"] = True
            return self._envelope(
                tool, label, target_type="ns", entities=ent.dedupe(entities), warnings=warnings, offset=offset,
                cap=limit, defang=defang, quota={"dnsdb": budget.snapshot("dnsdb")},
                results={"dnsdb": {"ok": not errors or bool(movers), "class": "passive-third-party",
                                   "data": {"calls": calls["n"]}, "error": "; ".join(errors) or None}},
                from_pair=old, to_pair=new, around=_iso(center),
                arrival_window={"from": _iso(int(center - w * 3600)), "to": _iso(int(center + w * 3600))},
                departure_window={"from": _iso(int(center - dw * 3600)), "to": _iso(int(center + dw * 3600))},
                movers=movers, mover_count=len(movers), arrived_on_new_pair=arrived_n,
                left_old_pair=departed_n, arrival_spread_hours=spread, strength=strength,
                strength_reasons=reasons, baseline=baseline, complete=not limit_hits, method_note=METHOD_NOTE)
        return self._safe(tool, None, run)
