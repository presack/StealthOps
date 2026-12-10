"""On-demand Shodan scans: a StealthService mixin (kept out of service.py on purpose).

Shodan's scanners contact the target, never this machine; the request goes to api.shodan.io with
the user's key.  Each IP costs one *scan* credit (separate from query credits, paid plans only).
Results land in Shodan's public index and appear in the normal host lookup once the scan is DONE.

Gates, in order (nothing is sent until all pass):
  StealthService(allow_scans=True)  - library default off; the MCP server passes --allow-scans,
                                      the console asks [y/N] before each scan
  passive_only                      - a scan makes Shodan contact the target on our behalf: refused
  target                            - one public IP, or a domain resolved (current routing mode) to at
                                      most max_ips public IPs; CDN edges skipped unless include_cdn
  key / credits / budget            - key with the most scan credits first; budget `shodan_scan`
                                      (month = used + credits left, learned from /api-info)

Cache scopes: `shodan:scan` (scan id -> IPs + submitting key index, so status checks can show the
results), and a finished scan drops the `shodan` / `shodan:history` entries of its IPs.
"""

from __future__ import annotations

import ipaddress
import os
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from stealthops import budget
from stealthops import cache
from stealthops import entities as ent
from stealthops import noise
from stealthops.utils import redact_obj, refang

SCAN_SCOPE = "shodan:scan"
SCAN_RECORD_TTL = 7 * 24 * 3600      # (the cache sweep still removes entries after 48 h)
DEFAULT_MAX_IPS = 4                  # a domain resolving to more than this needs max_ips=
HARD_MAX_IPS = 16
DEFAULT_TIMEOUT = 120                # seconds wait=True polls before handing back the scan id
MAX_TIMEOUT = 900
POLL_DELAYS = (3, 5, 8, 12, 15, 20, 30)  # then 30 s until the timeout
SCAN_CLASS = "third-party-scan"      # Shodan contacts the target for us

PUBLIC_NOTE = ("Shodan's scanners contact the target (not this machine) and the results go into Shodan's "
               "public index")
OPSEC_NOTE = ("an out-of-schedule Shodan probe right after other activity can tell a careful operator that "
              "someone is looking")
RESCAN_NOTE = ("Shodan won't rescan an IP it crawled in the last 24 hours (Enterprise plans excepted): "
               "the scan then finishes with older banners only")
PASSIVE_DETAIL = ("passive-only mode: a Shodan scan makes Shodan's scanners contact the target on your behalf. "
                  "Nothing was sent. Turn passive off ('passive off' in the console) to scan.")
DISABLED_DETAIL = ("on-demand scans spend Shodan scan credits and make Shodan contact the target; create "
                   "StealthService(allow_scans=True) (MCP: stealthops mcp --allow-scans). Nothing was sent.")
_SCAN_ROUTE = {"mode": "shodan-scanner", "passive_only": False, "tor_verified": None, "fallback_used": False,
               "via": "api.shodan.io (Shodan's scanners contact the target)"}


def max_ips_setting() -> int:
    raw = os.environ.get("STEALTHOPS_SHODAN_SCAN_MAX_IPS", "").strip()
    try:
        return max(1, min(int(raw), HARD_MAX_IPS)) if raw else DEFAULT_MAX_IPS
    except ValueError:
        return DEFAULT_MAX_IPS


def ip_problem(value: str) -> str | None:
    """Why an address can't be scanned (None = fine).  Checked before any credit is spent."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return "not an IP address"
    if addr.is_multicast:
        return "multicast address"
    if not addr.is_global:
        return "not a public address (private, reserved, documentation or bogon range)"
    return None


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _scan_key(scan_id: str) -> str:
    return str(scan_id).encode("utf-8").hex()  # scan ids are case-sensitive; cache keys are lower-cased


class ShodanScanMixin:
    """Methods mixed into StealthService.  Uses its _envelope / _safe / _keyed_call / _shodan_accounts."""

    allow_scans: bool = False
    passive_only: bool = False

    # ------------------------------------------------------------------ keys / credits / budget

    def _scan_accounts(self, fresh: bool = True) -> list[dict[str, Any]]:
        return self._shodan_accounts(fresh=fresh) if self.manager._keys.get("shodan") else []

    def _shodan_scan_key_order(self, accounts: list[dict[str, Any]], prefer: int | None = None) -> list[str]:
        """Keys with the most scan credits first; keys Shodan says have none go last.  `prefer` (a key
        index) goes first: status checks must use the account that submitted the scan."""
        keys = list(self.manager._keys.get("shodan", []))
        credits = {a["index"]: a.get("scan_credits") for a in accounts}

        def rank(i: int) -> tuple:
            c = credits.get(i)
            return (0 if i == prefer else 1, -(c if isinstance(c, int) else -1), i)
        return [keys[i] for i in sorted(range(len(keys)), key=rank)]

    def _shodan_scan_budget_sync(self, accounts: list[dict[str, Any]]) -> int | None:
        """Without STEALTHOPS_BUDGET_SHODAN_SCAN the monthly scan budget follows the account(s):
        scan credits used this month + credits left.  Returns the credits left (None = unknown)."""
        left = [a["scan_credits"] for a in accounts if isinstance(a.get("scan_credits"), int)]
        if not left:
            return None
        total = sum(max(0, c) for c in left)
        used = budget.usage("shodan_scan").get("month", 0)
        budget.set_runtime_limits("shodan_scan", {"month": used + total})
        return total

    def _scan_quota(self, credits_left: int | None) -> dict[str, Any]:
        quota: dict[str, Any] = {"shodan_scan": budget.snapshot("shodan_scan")}
        if credits_left is not None:
            quota["shodan_account"] = {"scan_credits_left": credits_left}
        return quota

    # ------------------------------------------------------------------ targets

    def _scan_targets(self, target: str, include_cdn: bool, max_ips: int
                      ) -> tuple[str, str, list[str], list[dict[str, str]], str | None]:
        """(clean target, target type, IPs to scan, skipped [{ip, reason}], error)."""
        text = refang(str(target or "").strip())
        cidr = False
        if "://" not in text and "/" in text:
            try:
                ipaddress.ip_address(text.split("/", 1)[0].strip("[]"))
                cidr = True
            except ValueError:
                pass
        if cidr or "," in text or " " in text:
            return text, "", [], [], "single_target_only: give one IP or one domain (CIDR ranges and lists are not supported)"
        host = (urlparse(text).hostname or "") if "://" in text else text.split("/", 1)[0]
        host = host.strip().rstrip(".").lower().strip("[]")
        if not host:
            return text, "", [], [], "target required: an IP or a domain"
        skipped: list[dict[str, str]] = []
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip:
            problem = ip_problem(host)
            if problem:
                return host, "ip", [], [{"ip": host, "reason": problem}], f"not_scannable: {problem}"
            cdn = noise.cdn_for_ip(host)
            if cdn and not include_cdn:
                return host, "ip", [], [{"ip": host, "reason": f"CDN edge ({cdn})"}], (
                    f"cdn_address: {host} is a {cdn} edge; a scan describes the CDN, not the site "
                    "(include_cdn=true to scan anyway)")
            return host, "ip", [host], [], None
        if ent.classify(host) != "domain":
            return host, "", [], [], "target must be a public IP or a domain"
        try:
            engine = self._engine(passive=False)
            values, _warning = engine._dns(host, "A")
        except Exception as exc:
            return host, "domain", [], [], f"resolve_failed: {str(exc)[:200]}"
        ips: list[str] = []
        for value in dict.fromkeys(str(v).strip() for v in values or []):
            problem = ip_problem(value)
            if problem:
                if problem != "not an IP address":
                    skipped.append({"ip": value, "reason": problem})
                continue
            cdn = noise.cdn_for_ip(value)
            if cdn and not include_cdn:
                skipped.append({"ip": value, "reason": f"CDN edge ({cdn})"})
                continue
            ips.append(value)
        if not ips:
            why = "every address is a CDN edge or not public" if skipped else "no A records"
            return host, "domain", [], skipped, f"nothing_to_scan: {why}"
        if len(ips) > max_ips:
            return host, "domain", ips, skipped, (
                f"too_many_ips: {host} resolves to {len(ips)} scannable IPs (limit {max_ips}); scan one IP, "
                f"or raise max_ips (up to {HARD_MAX_IPS}; STEALTHOPS_SHODAN_SCAN_MAX_IPS sets the default)")
        return host, "domain", ips, skipped, None

    # ------------------------------------------------------------------ public methods

    def shodan_scan(self, target: str, wait: bool = False, timeout: int = DEFAULT_TIMEOUT,
                    include_cdn: bool = False, max_ips: int | None = None, dry_run: bool = False,
                    defang: bool = False, _planned_ips: list[str] | None = None) -> dict[str, Any]:
        """Ask Shodan to scan one public IP (or a domain's A records) now.  SPENDS SCAN CREDITS (one per
        IP) and makes Shodan's scanners contact the target; results become public in Shodan.
        dry_run=True returns the plan (IPs, credits needed / left, budget) and sends nothing.
        wait=True polls the scan until DONE or `timeout` seconds and then returns the services Shodan
        now reports for each IP (fresh, not cached).  Needs StealthService(allow_scans=True); refused
        in passive-only mode."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import shodan
            tool = "shodan_scan"
            if not self.allow_scans:
                return self._envelope(tool, str(target or "")[:200], error="scans_disabled", sent=False,
                                      detail=DISABLED_DETAIL, route=dict(_SCAN_ROUTE))
            if self.passive_only:
                return self._envelope(tool, str(target or "")[:200], error="passive_only", sent=False,
                                      detail=PASSIVE_DETAIL, route=dict(_SCAN_ROUTE))
            self._refresh_keys()
            limit = max(1, min(int(max_ips or max_ips_setting()), HARD_MAX_IPS))
            if _planned_ips:
                clean, kind = str(target or "").strip().lower(), "planned"
                ips = [str(i) for i in _planned_ips]
                bad = [i for i in ips if ip_problem(i)]
                if bad or len(ips) > limit:
                    return self._envelope(tool, clean, error="invalid_plan", sent=False, route=dict(_SCAN_ROUTE))
                skipped: list[dict[str, str]] = []
            else:
                clean, kind, ips, skipped, error = self._scan_targets(target, include_cdn, limit)
                if error:
                    return self._envelope(tool, clean, target_type=kind or None, error=error, sent=False,
                                          skipped=skipped, candidate_ips=ips or None, route=dict(_SCAN_ROUTE))
            reason = self._skip_reason("shodan", "ip")
            if reason:
                return self._envelope(tool, clean, target_type=kind, error=reason, sent=False, route=dict(_SCAN_ROUTE))
            accounts = self._scan_accounts(fresh=True)
            known = [max(0, a["scan_credits"]) for a in accounts if isinstance(a.get("scan_credits"), int)]
            credits_left = sum(known) if known else None
            if self.enforce_budgets:
                self._shodan_scan_budget_sync(accounts)
            needed = len(ips)
            warnings = [PUBLIC_NOTE, OPSEC_NOTE, RESCAN_NOTE]
            plan = {"ips": ips, "skipped": skipped, "credits_needed": needed, "scan_credits_left": credits_left,
                    "budget_remaining": (budget.snapshot("shodan_scan").get("remaining") or {}).get("month")}
            if credits_left == 0 and all(isinstance(a.get("scan_credits"), int) for a in accounts):
                return self._envelope(tool, clean, target_type=kind, error="no_scan_credits", sent=False,
                                      detail="no configured Shodan key has scan credits (they come with paid plans)",
                                      plan=plan, quota=self._scan_quota(credits_left), route=dict(_SCAN_ROUTE))
            if self.enforce_budgets:
                remaining = plan["budget_remaining"]
                if remaining is not None and needed > remaining:
                    return self._envelope(tool, clean, target_type=kind,
                                          error="budget_exhausted" if remaining == 0 else "budget_insufficient",
                                          sent=False, plan=plan, quota=self._scan_quota(credits_left),
                                          detail="StealthOps' shodan_scan budget is lower than the credits this "
                                                 "scan needs; set STEALTHOPS_BUDGET_SHODAN_SCAN=month=<n> to change it",
                                          route=dict(_SCAN_ROUTE))
            if dry_run:
                return self._envelope(tool, clean, target_type=kind, sent=False, dry_run=True, plan=plan,
                                      warnings=warnings, quota=self._scan_quota(credits_left), route=dict(_SCAN_ROUTE))
            keys = self._shodan_scan_key_order(accounts)
            submitted_at = _now()
            submit = self._keyed_call("shodan", lambda key: shodan.scan_submit(ips, key), keys=keys,
                                      retry_codes=("401", "402", "403", "429"))
            if submit.get("error") or not submit.get("id"):
                error = submit.get("error") or "shodan returned no scan id"
                return self._envelope(tool, clean, target_type=kind, error=f"shodan: {error}", sent=False,
                                      plan=plan, quota=self._scan_quota(credits_left), route=dict(_SCAN_ROUTE),
                                      detail="Shodan refused the scan; no scan credits were spent by StealthOps' count")
            spent = submit.get("count") if isinstance(submit.get("count"), int) else needed
            budget.record("shodan_scan", max(1, spent))
            used_key = getattr(self._last_key, "shodan", None)
            all_keys = self.manager._keys.get("shodan", [])
            key_index = all_keys.index(used_key) if used_key in all_keys else None
            record = {"id": submit["id"], "ips": ips, "target": clean, "submitted_at": submitted_at,
                      "key_index": key_index}
            cache.put(_scan_key(submit["id"]), SCAN_SCOPE, record)
            if isinstance(submit.get("credits_left"), int):
                credits_left = submit["credits_left"]
            scan = {"id": submit["id"], "count": submit.get("count"), "credits_left": submit.get("credits_left"),
                    "status": "SUBMITTING", "submitted_at": submitted_at}
            if not wait:
                warnings.append(f"scan submitted: check it with shodan_scan_status('{submit['id']}') "
                                "(console: shodan scan status <id>); scans take from seconds to many minutes")
                return self._scan_envelope(clean, kind, scan, record, None, warnings, credits_left, defang)
            return self._finish_scan(clean, kind, record, scan, timeout, warnings, credits_left, defang)
        return self._safe("shodan_scan", target, run)

    def shodan_scan_status(self, scan_id: str, include_results: bool = True, wait: bool = False,
                           timeout: int = DEFAULT_TIMEOUT, ip: str | None = None,
                           defang: bool = False) -> dict[str, Any]:
        """Status of an on-demand scan (SUBMITTING, QUEUE, PROCESSING, DONE); free.  When DONE and
        include_results, the services Shodan now reports for the scanned IPs (fresh host lookups, free).
        The scanned IPs are remembered for 48 h; for older scans pass ip=.  wait=True polls until DONE
        or `timeout` seconds."""
        def run() -> dict[str, Any]:
            tool = "shodan_scan_status"
            sid = str(scan_id or "").strip()
            if not sid or not sid.isalnum() or len(sid) > 64:
                return self._envelope(tool, sid[:64], error="invalid_scan_id")
            self._refresh_keys()
            reason = self._skip_reason("shodan", "ip")
            if reason:
                return self._envelope(tool, sid, error=reason)
            hit = cache.get(_scan_key(sid), SCAN_SCOPE, ttl=SCAN_RECORD_TTL)
            record = dict(hit[0]) if hit else {"id": sid, "ips": [], "target": None, "submitted_at": None,
                                               "key_index": None}
            warnings: list[str] = []
            if ip:
                clean_ip = refang(str(ip).strip())
                problem = ip_problem(clean_ip)
                if problem:
                    return self._envelope(tool, sid, error=f"invalid ip: {problem}")
                record["ips"] = [clean_ip]
            elif not hit and include_results:
                warnings.append("this scan's IPs aren't known here (submitted elsewhere or over 48 h ago): pass "
                                "ip= to see its results")
            scan = {"id": sid}
            if wait:
                return self._finish_scan(record.get("target") or sid, "scan", record, scan, timeout, warnings,
                                         None, defang, tool=tool, include_results=include_results)
            status = self._poll_once(record)
            scan.update(status)
            done = scan.get("status") == "DONE"
            hosts = self._scan_results(record) if (done and include_results and record.get("ips")) else None
            if status.get("error"):
                warnings.append(f"shodan: {status['error']}")
            elif not done:
                warnings.append(f"scan is {scan.get('status') or 'pending'}: check again in a minute")
            return self._scan_envelope(record.get("target") or sid, "scan", scan, record, hosts, warnings, None,
                                       defang, tool=tool)
        return self._safe("shodan_scan_status", scan_id, run)

    # ------------------------------------------------------------------ internals

    def _poll_once(self, record: dict[str, Any]) -> dict[str, Any]:
        from stealthops.enrichment.providers import shodan
        keys = self._shodan_scan_key_order([], prefer=record.get("key_index"))
        out = self._keyed_call("shodan", lambda key: shodan.scan_status(record["id"], key), keys=keys,
                               retry_codes=("401", "403", "404"))
        return {k: v for k, v in out.items() if k in ("status", "count", "created", "error")}

    def _finish_scan(self, target: str, kind: str, record: dict[str, Any], scan: dict[str, Any], timeout: int,
                     warnings: list[str], credits_left: int | None, defang: bool, tool: str = "shodan_scan",
                     include_results: bool = True) -> dict[str, Any]:
        deadline = time.monotonic() + max(1, min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT))
        polls = 0
        while True:
            status = self._poll_once(record)
            polls += 1
            scan.update(status)
            if status.get("error") or scan.get("status") == "DONE":
                break
            delay = POLL_DELAYS[min(polls - 1, len(POLL_DELAYS) - 1)]
            if time.monotonic() + delay > deadline:
                break
            time.sleep(delay)
        scan["polls"] = polls
        hosts = None
        if status.get("error"):
            warnings.append(f"shodan: {status['error']}")
        elif scan.get("status") != "DONE":
            warnings.append(f"scan still {scan.get('status') or 'pending'} after {timeout}s: check later with "
                            f"shodan_scan_status('{record['id']}') (console: shodan scan status {record['id']})")
        elif include_results and record.get("ips"):
            hosts = self._scan_results(record)
        return self._scan_envelope(target, kind, scan, record, hosts, warnings, credits_left, defang, tool=tool)

    def _scan_results(self, record: dict[str, Any]) -> dict[str, Any]:
        """Fresh current banners per scanned IP; banners at/after the scan are marked new_in_scan."""
        from stealthops.enrichment.providers import shodan
        since = str(record.get("submitted_at") or "")[:19]
        keys = self._shodan_scan_key_order([], prefer=record.get("key_index"))
        hosts: dict[str, Any] = {}
        for ip in record.get("ips") or []:
            payload = self._keyed_call("shodan", lambda key, ip=ip: shodan.host_now(ip, key), keys=keys,
                                       retry_codes=("401", "403", "429"))
            for scope in ("shodan", "shodan:passive", "shodan:history"):
                cache.delete(ip, scope)  # older cached host data no longer reflects the scan
            if since and not payload.get("error"):
                fresh = 0
                for row in payload.get("services") or []:
                    if str(row.get("timestamp") or "")[:19] >= since:
                        row["new_in_scan"] = True
                        fresh += 1
                payload["services_seen_by_scan"] = fresh
            hosts[ip] = payload
        return hosts

    def _scan_envelope(self, target: str, kind: str, scan: dict[str, Any], record: dict[str, Any],
                       hosts: dict[str, Any] | None, warnings: list[str], credits_left: int | None,
                       defang: bool, tool: str = "shodan_scan") -> dict[str, Any]:
        found: list[dict[str, Any]] = []
        errors: list[str] = []
        for ip, payload in (hosts or {}).items():
            if payload.get("error"):
                errors.append(f"{ip}: {payload['error']}")
                continue
            if payload.get("note"):
                warnings.append(f"{ip}: {payload['note']}")
            if hosts and record.get("submitted_at") and not payload.get("services_seen_by_scan") and payload.get("services"):
                warnings.append(f"{ip}: no banner is newer than the scan yet (results can lag, or Shodan skipped a "
                                "recently crawled IP): check again in a few minutes")
            when = payload.get("last_update")
            found.append(ent._entity("ip", ip, "shodan", "scanned on demand by Shodan", last_seen=when,
                                     link=f"https://www.shodan.io/host/{ip}"))
            names = list(payload.get("hostnames") or [])
            names += [str(r["cert_cn"]).lstrip("*.") for r in payload.get("services") or [] if r.get("cert_cn")]
            for name in dict.fromkeys(names):
                if ent.classify(str(name)) == "domain":
                    found.append(ent._entity("domain", str(name), "shodan", f"hostname / certificate name on {ip}",
                                             last_seen=when))
        warnings.extend(f"shodan: {e}" for e in errors)
        data = {"scan": scan, "ips": record.get("ips") or []}
        if hosts is not None:
            data["hosts"] = hosts
        entities = noise.tag_entities(ent.dedupe(found), "", {}) if found else []
        quota = self._scan_quota(credits_left)
        envelope = self._envelope(tool, target, target_type=kind, results={"shodan": {
            "ok": not errors and not scan.get("error"), "class": SCAN_CLASS, "cached_at": None, "data": data,
            "error": scan.get("error")}}, entities=entities, warnings=warnings, defang=defang, quota=quota,
            route=dict(_SCAN_ROUTE), sent=tool == "shodan_scan", scan_id=scan.get("id"),
            scan_status=scan.get("status"), result_cap=200)
        return redact_obj(envelope, self._secrets())
