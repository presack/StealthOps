"""StealthOps service layer: structured, print-free results for automation.

The MCP server *must* use this module; the CLI/web may.  Every public method
returns a plain dict in the documented result shape (README, MCP section;
schema_version 1) and never raises, never prints and never returns an API key.

Safety rules enforced here (not left to the caller):
- Every engine is built with block_non_tor=True: a Tor-routed step never
  falls back to direct.
- Passive tools run with passive_only=True: no live DNS, PTR or header fetch,
  no "resolver"-class providers, no urlscan submissions.
- Active tools (`active_fetch`, `asset_hash`) and `ns_lookup` require a Tor
  circuit verified within TOR_MAX_AGE seconds; otherwise they return
  {"error": "tor_unavailable", "sent": false} without sending anything.
- Provider budgets are enforced before each real (non-cached) lookup.
- Results pass through key redaction as a final step.

Library use (supported, kept stable across refactors):

    from stealthops import StealthService          # or: from stealthops.service import StealthService
    svc = StealthService(max_result_bytes=None)    # None: whole lists, no 40 KB shrinking (default is
                                                   # shaped for an LLM context, like the MCP server)

The methods in STABLE_METHODS keep their names, parameters and result shape (schema_version 1;
new keys may be added, none removed).  Anything starting with "_" is internal.  Keys, cache,
budget counters and redaction are shared with the CLI, console, web UI and MCP server.
Results say when StealthOps changed your input: urlscan_search sets query_rewritten_from when a
bare tracker ID was rewritten to the filename: form urlscan can match.

Layout: this package keeps the infrastructure (keys, budgets, envelope, provider runs), lookup,
dns_history and rdap_domain; each tool family lives in a mixin module (pivot_tools, case_tools,
urlscan_tools, bulk_tools, shodan_tools, censys_tools, vt_tools, active_tools; shodan scans in
stealthops/shodan_scan.py).  Constants/helpers: _common.py; RDAP/WHOIS normalization:
registration.py.  Both are re-exported here so `from stealthops.service import X` keeps working.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from stealthops import budget, cache, cases, entities as ent, noise

# Set while file_lookup runs its per-source tools: their envelopes keep every entity and the full
# result lists, skip the case store and the size shrink; the combined envelope does all of that once.
_SUBCALL: contextvars.ContextVar[bool] = contextvars.ContextVar("stealthops_subcall", default=False)
from stealthops.core_ops import (
    COLLECTOR_TRAFFIC_CLASSES,
    QueryConfig,
    StealthQueryEngine,
    TOR_CATEGORIES,
    normalize_route_mode,
)
from stealthops.enrichment.manager import (
    EnrichmentManager,
    OPTIONAL_KEY_ENV,
    PROVIDER_ALIASES,
    PROVIDER_SPECS,
    parse_enrichment_selection,
    provider_available_in_mode,
)
from stealthops.enrichment.providers._shared import classify_target
from stealthops.tor_engine import TorEngine
from stealthops.utils import redact, redact_obj, refang

from stealthops.service._common import (
    DEFAULT_LIST_CAP,
    HISTORY_PROVIDERS,
    MAX_LIST_CAP,
    MAX_RESULT_BYTES,
    RESULT_LIST_CAP,
    SCHEMA_VERSION,
    SHODAN_API_INFO_TTL,
    SHRINK_EXEMPT_TOOLS,
    TOR_MAX_AGE,
    _PASSIVE_VARIANT_SCOPES,
    _cap_lists,
    _collapse_low_value_rrsets,
    _has_list_data,
    _host,
    _iso,
    _partial_errors,
    _read_user_env,
    _scope_warnings,
    _shrink_to_fit,
    _summarize_payload,
    _utcnow,
    log,
)
from stealthops.service.registration import normalize_registration

from stealthops.shodan_scan import ShodanScanMixin
from stealthops.service.pivot_tools import PivotToolsMixin
from stealthops.service.case_tools import CaseToolsMixin
from stealthops.service.urlscan_tools import UrlscanToolsMixin
from stealthops.service.bulk_tools import BulkToolsMixin
from stealthops.service.shodan_tools import ShodanToolsMixin
from stealthops.service.censys_tools import CensysToolsMixin
from stealthops.service.vt_tools import VirusTotalToolsMixin
from stealthops.service.active_tools import ActiveToolsMixin
from stealthops.service.archive_tools import ArchiveToolsMixin
from stealthops.service.otx_tools import OtxToolsMixin
from stealthops.service.spur_tools import SpurToolsMixin
from stealthops.service.ripedb_tools import RipeDbToolsMixin
from stealthops.service.abuse_tools import AbuseToolsMixin
from stealthops.service.file_tools import FileToolsMixin, SampleToolsMixin
from stealthops.service.vt_sweep_tools import VtSweepMixin
from stealthops.service.batch_tools import RegistrationBatchMixin
from stealthops.service.comove_tools import CoMoveMixin
from stealthops.service.ns_comove_tools import NsComoveMixin
from stealthops.service.censys_bulk_tools import CensysBulkMixin
from stealthops.service.malpedia_tools import MalpediaMixin
from stealthops.service.vt_search_tools import VtSearchMixin
from stealthops.service.whois_history_tools import WhoisHistoryMixin

# A bare MD5 / SHA-1 / SHA-256 (lookup refuses it: see vt_file).
_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")

# Re-exports: `from stealthops.service import X` keeps working for the public constants
# (STABLE_METHODS, SCHEMA_VERSION, ...) and the private helpers callers/tests reach for.
from stealthops.service._common import (  # noqa: E402,F401
    ASSET_MAX_BYTES,
    BODY_RETURN_LIMIT,
    BULK_DEFAULT_PROVIDERS,
    BULK_GEO_PRIORITY,
    BULK_KEEP_JOBS,
    BULK_MAX_TARGETS,
    BULK_WORKERS,
    CALLS_PER_LOOKUP,
    CENSYS_CREDITS_TTL,
    CENSYS_LOW_CREDITS,
    COMMON_SCRIPT_HOSTS,
    CT_MASS_ISSUANCE,
    DEFAULT_FETCH_BYTES,
    EXTRA_PLATFORM_SUFFIXES,
    FETCH_ERROR_CLASSES,
    FETCH_HEADERS,
    FETCH_TIMEOUT,
    LOW_VALUE_RRTYPES,
    MAX_FETCH_BYTES,
    MAX_REDIRECTS,
    SHRINK_STRING_CHARS,
    STABLE_METHODS,
    URLSCAN_DECODED_CAP,
    URLSCAN_DECODED_CHARS,
    URLSCAN_INDICATOR_CAP,
    URLSCAN_RESULT_LIST_CAP,
    URLSCAN_RESULT_TTL,
    URLSCAN_SCRIPT_MAX_BYTES,
    VT_DOWNLOAD_DEFAULT_BYTES,
    VT_DOWNLOAD_MAX_BYTES,
)
from stealthops.service._common import (  # noqa: E402,F401  (re-exports)
    _decode_page,
    _peer_certificate,
    _platform_registrable,
)


def _stale_inherited(inherited: str | None, user_value: str) -> bool:
    """True when an inherited comma-separated key list is a strict subset of the user variable's
    (the user added a key after this process's shell started).  A different value is kept: it may be
    a deliberate per-shell override."""
    if not inherited:
        return False
    have = {k.strip() for k in inherited.split(",") if k.strip()}
    want = {k.strip() for k in user_value.split(",") if k.strip()}
    return bool(have) and have < want


class StealthService(
    PivotToolsMixin,
    CaseToolsMixin,
    UrlscanToolsMixin,
    BulkToolsMixin,
    ShodanToolsMixin,
    CensysToolsMixin,
    VirusTotalToolsMixin,
    ActiveToolsMixin,
    ArchiveToolsMixin,
    OtxToolsMixin,
    SpurToolsMixin,
    RipeDbToolsMixin,
    AbuseToolsMixin,
    FileToolsMixin,
    SampleToolsMixin,
    VtSweepMixin,
    RegistrationBatchMixin,
    CoMoveMixin,
    NsComoveMixin,
    CensysBulkMixin,
    MalpediaMixin,
    VtSearchMixin,
    WhoisHistoryMixin,
    ShodanScanMixin,
):
    def __init__(
        self,
        tor_engine: TorEngine | Any | None = None,
        route_mode: str = "stealth",
        manager: EnrichmentManager | None = None,
        enforce_budgets: bool = True,
        load_keystore: bool = True,
        max_result_bytes: int | None = MAX_RESULT_BYTES,
        allow_active: bool = False,
        allow_scans: bool = False,
        passive_only: bool = False,
    ) -> None:
        """max_result_bytes: results are shaped for an LLM context by default (lists inside provider
        data capped, anything over ~40 KB shrunk with a warning).  Library callers pass None to get
        every row unshrunk; entity paging (cap/offset) still applies.
        allow_active: active_fetch / asset_hash contact the target (through Tor); they refuse with
        error "active_disabled" and send nothing unless this is True (the MCP server passes its
        --allow-active flag).
        allow_scans: shodan_scan spends Shodan scan credits and makes Shodan's scanners contact the
        target; it refuses with error "scans_disabled" unless this is True (MCP: --allow-scans).
        passive_only: refuse anything that makes someone contact the target on our behalf
        (shodan_scan); the console keeps it in step with 'passive on|off'."""
        self.max_result_bytes = max_result_bytes
        self.allow_active = bool(allow_active)
        self.allow_scans = bool(allow_scans)
        self.passive_only = bool(passive_only)
        if load_keystore:
            try:
                from stealthops import keystore
                keystore.load_into_environ()
            except Exception:  # pragma: no cover - keystore optional in tests
                pass
        self.tor = tor_engine or TorEngine(status_callback=lambda msg: log.info("tor: %s", msg))
        self.route_mode = normalize_route_mode(route_mode, "stealth") or "stealth"
        self.manager = manager or EnrichmentManager()
        self.enforce_budgets = enforce_budgets
        self.manager.enforce_budgets = enforce_budgets  # checks never record: a second check costs nothing
        self._keys_lock = threading.Lock()
        self._key_env_names = {v.upper() for spec in PROVIDER_SPECS.values() for v in spec.env_vars}
        self._key_env_names.add("CENSYS_ORGANIZATION_ID")  # unlocks Censys search/history: picked up like a key
        self._key_env_names.add("DNSDB_API_ROOT")  # FSI-only DNSDB keys are useless without it
        self._key_env_names.update(OPTIONAL_KEY_ENV.values())  # optional keys (PeeringDB, ipinfo)
        self._user_env_at_start = _read_user_env(self._key_env_names)
        self._env_from_user_store: set[str] = set()
        self._user_store_missing: set[str] = set()  # taken because the process had no value at all
        self._last_key = threading.local()
        self._bulk_jobs: dict[str, dict[str, Any]] = {}
        self._active_case: str | None = None
        self._bulk_lock = threading.Lock()

    # ------------------------------------------------------------------ infra

    def _sync_vt_budget(self) -> None:
        """Bring the VirusTotal budget in line with the keys' own quotas BEFORE a job plans against it
        (the sync otherwise happens on the first call: a plan read the 500/day default and refused)."""
        if not self.enforce_budgets:
            return
        try:
            self.manager.ordered_keys("virustotal")
        except Exception:
            pass

    def _engine(self, passive: bool, mode: str | None = None) -> StealthQueryEngine:
        return StealthQueryEngine(
            self.tor,
            QueryConfig(route_mode=mode or self.route_mode, block_non_tor=True, passive_only=passive),
        )

    def _refresh_keys(self) -> None:
        """keys.env (re-read every call) wins; on Windows a user-level variable changed since this
        process started (e.g. a key added in System Properties while the MCP server runs) comes next;
        otherwise the environment the process was started with."""
        with self._keys_lock:
            file_vars: dict[str, str] = {}
            try:
                from stealthops import keystore
                keystore.sync_into_environ()
                file_vars = {k.upper(): v for k, v in keystore._read_file().items() if v}
            except Exception:
                pass
            for name, value in _read_user_env(self._key_env_names).items():
                # Unchanged since start = the process inherited it, unless the process has no value at all
                # (launched from a session older than the key: the user variable is the only copy).
                unchanged = value == self._user_env_at_start.get(name)
                if unchanged and _stale_inherited(os.environ.get(name), value):
                    # The process inherited an older copy (a shell opened before a key was added):
                    # every inherited key is still in the user variable, which has more.  Take it.
                    unchanged = False
                if name in file_vars or (unchanged and name in os.environ and name not in self._env_from_user_store):
                    continue
                if unchanged and name not in self._env_from_user_store:
                    self._user_store_missing.add(name)
                elif not unchanged:
                    self._user_store_missing.discard(name)
                if os.environ.get(name) != value:
                    os.environ[name] = value
                self._env_from_user_store.add(name)
            self.manager.reload_keys()

    def _key_source(self, provider: str) -> dict[str, Any]:
        """How many keys a provider has and where they came from (never the keys)."""
        spec = PROVIDER_SPECS.get(provider)
        names = [v.upper() for v in (spec.env_vars if spec else ())]
        try:
            from stealthops import keystore
            file_vars = {k.upper() for k, v in keystore._read_file().items() if v}
            from_windows = set(keystore.FROM_WINDOWS)
        except Exception:
            file_vars, from_windows = set(), set()
        source = None
        for name in names:
            if not os.environ.get(name):
                continue
            source = ("keys.env" if name in file_vars
                      else "user environment (not inherited by this process)" if name in self._user_store_missing
                      else "user environment (newer than this process's copy)" if name in self._env_from_user_store
                      else "Windows user environment (via WSL)" if name in from_windows
                      else "process environment")
            break
        return {"keys_configured": len(self.manager._keys.get(provider, [])), "key_source": source}

    def _shodan_accounts(self, fresh: bool = False) -> list[dict[str, Any]]:
        """Plan and query credits per configured Shodan key, by 0-based index (free /api-info,
        cached an hour per key under a hash of the key; the key itself is never returned)."""
        from stealthops.enrichment.providers import shodan
        out: list[dict[str, Any]] = []
        for i, key in enumerate(self.manager._keys.get("shodan", [])):
            ck = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
            hit = None if fresh else cache.get(ck, "shodan:api_info", ttl=SHODAN_API_INFO_TTL)
            if hit:
                info = dict(hit[0])
            else:
                info = redact_obj(shodan.api_info(key), self._secrets())
                if not info.get("error"):
                    cache.put(ck, "shodan:api_info", info)
            out.append({"index": i, **{k: v for k, v in info.items() if k in ("plan", "query_credits",
                                                                            "scan_credits", "error")}})
        return out

    def _shodan_key_order(self) -> list[str]:
        """Shodan keys, the one with the most query credits first (a paid key before a dev key)."""
        keys = list(self.manager._keys.get("shodan", []))
        if len(keys) < 2:
            return keys
        credits = {a["index"]: a.get("query_credits") for a in self._shodan_accounts()}
        order = sorted(range(len(keys)),
                       key=lambda i: (-(credits[i] if isinstance(credits.get(i), int) else -1), i))
        return [keys[i] for i in order]

    def _shodan_budget_sync(self) -> list[dict[str, Any]]:
        """Without STEALTHOPS_BUDGET_SHODAN_SEARCH, the monthly search budget follows the account:
        credits used this month + credits Shodan says are left (all keys)."""
        accounts = self._shodan_accounts() if self.manager._keys.get("shodan") else []
        left = [a["query_credits"] for a in accounts if isinstance(a.get("query_credits"), int)]
        if left:
            used = budget.usage("shodan_search").get("month", 0)
            budget.set_runtime_limits("shodan_search", {"month": used + sum(left)})
        return accounts

    def _secrets(self) -> set[str]:
        return self.manager.secret_values()

    def _finish(self, result: dict[str, Any]) -> dict[str, Any]:
        return redact_obj(result, self._secrets())

    def _envelope(
        self,
        tool: str,
        target: str | None,
        *,
        target_type: str | None = None,
        results: dict[str, Any] | None = None,
        entities: list[dict[str, Any]] | None = None,
        warnings: list[str] | None = None,
        quota: dict[str, Any] | None = None,
        route: dict[str, Any] | None = None,
        cap: int = DEFAULT_LIST_CAP,
        offset: int = 0,
        defang: bool = False,
        error: str | None = None,
        result_cap: int = RESULT_LIST_CAP,
        **extra: Any,
    ) -> dict[str, Any]:
        subcall = _SUBCALL.get()
        cap = len(entities or []) + 1 if subcall else max(1, min(int(cap or DEFAULT_LIST_CAP), MAX_LIST_CAP))
        offset = max(0, int(offset or 0))
        truncated: dict[str, int] = {}
        results = (_cap_lists(results or {}, result_cap, "results", truncated)
                   if self.max_result_bytes is not None and not subcall else (results or {}))
        all_entities = entities or []
        page = all_entities[offset:offset + cap]
        more_entities = offset + cap < len(all_entities)
        if len(all_entities) > cap:
            truncated["entities"] = len(all_entities)
        out: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "tool": tool,
            "target": target,
            "target_type": target_type,
            "defanged": bool(defang),
            "route": dict(route) if route else {"mode": self.route_mode, "passive_only": True, "tor_verified": None, "fallback_used": False,
                               "registry_via_tor": "registry" in TOR_CATEGORIES.get(self.route_mode, frozenset())},
            "results": results,
            "entities": page,
            "entity_count": len(all_entities),
            "warnings": warnings or [],
            "truncated": bool(truncated),
            "truncated_fields": truncated,
            "next_offset": offset + cap if more_entities else None,
            "quota": quota or {},
            "generated_at": _utcnow(),
        }
        if error:
            out["error"] = error
        if isinstance(out.get("route"), dict):
            out["route"].setdefault("registry_via_tor",
                                    "registry" in TOR_CATEGORIES.get(self.route_mode, frozenset()))
        out.update(extra)
        for item in all_entities:
            if isinstance(item, dict) and "tier" not in item:
                item["tier"] = cases.suggest_tier(item)
        if (self._active_case and all_entities and not error and offset == 0 and not subcall
                and not tool.startswith(("case_", "export"))):
            try:
                added = cases.add_entities(self._active_case, all_entities, tool=tool, target=target)
                out["case"] = {"name": self._active_case, "added": added}
            except Exception as exc:  # the case store never breaks a result
                out["warnings"].append(f"case store: {type(exc).__name__}")
        if defang:
            out["results"] = ent.defang_obj(out["results"])
            out["entities"] = [dict(e, value=ent.defang(e["value"])) for e in out["entities"]]
            if out.get("target"):
                out["target"] = ent.defang(out["target"])
        if tool not in SHRINK_EXEMPT_TOOLS and self.max_result_bytes is not None and not subcall:
            out = _shrink_to_fit(out, offset, self.max_result_bytes)
        return self._finish(out)

    def _safe(self, tool: str, target: str | None, fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        try:
            return fn()
        except Exception as exc:  # never raise to the MCP layer
            log.warning("%s failed: %s", tool, redact(str(exc), self._secrets()))
            return self._envelope(tool, target, error=f"internal_error: {redact(str(exc), self._secrets())[:300]}")

    def _tor_ready(self) -> bool:
        """Verified circuit no older than TOR_MAX_AGE; starts local Tor if needed."""
        try:
            if self.tor.verify_circuit(cached=True, max_age=TOR_MAX_AGE):
                return True
            if hasattr(self.tor, "ensure_tor") and self.tor.ensure_tor():
                return bool(self.tor.verify_circuit(cached=True, max_age=TOR_MAX_AGE))
        except Exception as exc:
            log.warning("tor check failed: %s", exc)
        return False

    def _tor_unavailable(self, tool: str, target: str | None) -> dict[str, Any]:
        reason = getattr(self.tor, "last_error", None) or "Tor circuit could not be verified"
        return self._envelope(
            tool, target, error="tor_unavailable", sent=False,
            detail=f"{reason}. Nothing was sent. This tool never falls back to a direct connection.",
            route={"mode": "tor-only", "passive_only": False, "tor_verified": False, "fallback_used": False},
        )

    # ------------------------------------------------------------- providers

    def spur_accounts(self) -> list[dict[str, Any]]:
        """Spur keys: free /status read per key (balance, tier), cached 10 min."""
        from stealthops.enrichment.providers import spur
        import hashlib
        out = []
        for i, key in enumerate(self.manager._keys.get("spur", [])):
            ck = hashlib.sha256(key.encode()).hexdigest()
            hit = cache.get(ck, "spur:status", ttl=600)
            info = hit[0] if hit else spur.status(key)
            if not hit and not info.get("error"):
                cache.put(ck, "spur:status", info)
            out.append({"index": i, **info})
        return out

    def list_providers(self) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            self._refresh_keys()
            status = self.manager.provider_status()
            aliases: dict[str, list[str]] = {}
            for alias, prov in PROVIDER_ALIASES.items():
                if alias != prov:
                    aliases.setdefault(prov, []).append(alias)
            providers = {}
            for name, spec in PROVIDER_SPECS.items():
                item = status.get(name, {})
                providers[name] = {
                    "display_name": spec.display_name,
                    "aliases": sorted(aliases.get(name, [])),
                    "target_types": list(spec.target_types),
                    "traffic_class": spec.traffic_class,
                    "runs_in_passive_lookup": spec.traffic_class == "passive-third-party",
                    "key_required": bool(spec.env_vars),
                    "key_configured": bool(item.get("has_key")) if spec.env_vars else None,
                    "available": bool(item.get("has_key")) and provider_available_in_mode(name),
                    "on_demand_only": spec.opt_in,
                    "in_default_lookup": (
                        "yes" if (bool(item.get("has_key")) and provider_available_in_mode(name)
                                  and not spec.opt_in and spec.traffic_class == "passive-third-party")
                        else "no: disabled in hosted mode" if not provider_available_in_mode(name)
                        else "no: on-demand only (name it in providers=[...])" if spec.opt_in
                        else "no: resolver class (queries the target's nameservers)" if spec.traffic_class != "passive-third-party"
                        else "no: API key not configured (set-key in the console)"
                    ),
                    "budget": budget.snapshot(name),
                }
                if spec.env_vars:
                    providers[name].update(self._key_source(name))
            if self.manager._keys.get("censys"):
                providers["censys"]["account"] = self._censys_budget_sync()
            if self.manager._keys.get("virustotal"):
                self.manager.vt_accounts(fresh=True)   # free read: no stale "used" next to the ledger
                self.manager.ordered_keys("virustotal")
                providers["virustotal"]["accounts"] = [
                    {k: a.get(k) for k in ("index", "daily_used", "daily_allowed", "monthly_used", "monthly_allowed",
                                           "group_daily_used", "group_daily_allowed", "public", "read_at", "error")
                     if a.get(k) is not None}
                    for a in self.manager.vt_accounts()]
                local = budget.usage("virustotal")
                providers["virustotal"]["usage"] = {
                    "used_local": {"day": local.get("day", 0), "month": local.get("month", 0)},
                    "used_account": {"day": sum(a.get("daily_used") or 0 for a in providers["virustotal"]["accounts"]),
                                     "month": sum(a.get("monthly_used") or 0
                                                  for a in providers["virustotal"]["accounts"])},
                    "note": ("used_local = calls StealthOps sent from this machine (all its processes, UTC day; "
                             "budget.used is the same ledger); used_account = what VirusTotal reports for the keys "
                             "(read now; lookups reuse a reading for up to 10 min, see read_at). The account is "
                             "higher when the keys are also used elsewhere; group_daily_used is the whole group's "
                             "day, shared with its other users. The budget takes the larger of the two."),
                }
                providers["virustotal"]["key_order"] = "most daily quota left first"
                providers["virustotal"]["budget"] = budget.snapshot("virustotal")
            if self.manager._keys.get("shodan"):
                accounts = self._shodan_budget_sync()
                providers["shodan"]["accounts"] = accounts
                providers["shodan"]["key_order"] = ("most query credits first" if len(accounts) > 1 else None)
                providers["shodan"]["search_budget"] = budget.snapshot("shodan_search")
                self._shodan_scan_budget_sync(accounts)
                providers["shodan"]["scan_budget"] = budget.snapshot("shodan_scan")
                providers["shodan"]["scans_enabled"] = self.allow_scans
            if self.manager._keys.get("spur"):
                providers["spur"]["accounts"] = self.spur_accounts()
            core = {name: cls for name, cls in COLLECTOR_TRAFFIC_CLASSES.items()}
            from stealthops import versioncheck
            versions, version_warnings = versioncheck.status()
            return self._envelope("list_providers", None, results={"providers": providers, "core_collectors": core},
                                  cap=MAX_LIST_CAP, result_cap=MAX_LIST_CAP, versions=versions,
                                  warnings=version_warnings)
        return self._safe("list_providers", None, run)

    def _resolve_providers(self, requested: list[str] | str | None, target_type: str, warnings: list[str],
                           allowed: tuple[str, ...] | None = None) -> tuple[list[str], list[dict[str, str]]]:
        """(providers to run, skipped [{provider, reason}]) for this target."""
        default = requested is None or requested == [] or str(requested).strip().lower() in ("", "all", "all-enabled")
        if default:
            # Every provider that would be in "all" if it had a key: list the
            # unconfigured ones as skipped so their absence is explained.
            candidates = [n for n in sorted(PROVIDER_SPECS) if not PROVIDER_SPECS[n].opt_in]
        else:
            raw = requested if isinstance(requested, str) else ",".join(str(p) for p in requested)
            tokens = [t.strip().lower() for t in raw.replace(";", ",").split(",") if t.strip()]
            for token in tokens:
                if PROVIDER_ALIASES.get(token, token) not in PROVIDER_SPECS and token not in ("all", "all-enabled"):
                    warnings.append(f"unknown provider '{token}' ignored")
            candidates = []
            for name in parse_enrichment_selection(raw):
                if name == "all-enabled":
                    candidates.extend(n for n in sorted(PROVIDER_SPECS) if not PROVIDER_SPECS[n].opt_in)
                else:
                    candidates.append(name)
        run: list[str] = []
        skipped: list[dict[str, str]] = []
        for name in dict.fromkeys(candidates):
            if allowed and name not in allowed:
                skipped.append({"provider": name, "reason": "not_a_history_provider"})
                continue
            reason = self._skip_reason(name, target_type)
            if reason:
                skipped.append({"provider": name, "reason": reason})
            else:
                run.append(name)
        return run, skipped

    def _skip_reason(self, provider: str, target_type: str) -> str | None:
        """Why a provider won't run for this target (None = it will run)."""
        spec = PROVIDER_SPECS[provider]
        if not provider_available_in_mode(provider):
            return "disabled_in_hosted_mode"
        if target_type not in spec.target_types:
            return f"unsupported_target_type:{target_type}"
        if spec.traffic_class != "passive-third-party":
            return "not_passive: queries target-controlled nameservers"
        if spec.env_vars and not self.manager._provider_accessible(provider):
            return "missing_api_key"
        return None

    def _wait_for_minute_budget(self, provider: str, max_wait: float = 20.0) -> None:
        """Per-minute limits reset quickly: wait briefly instead of failing a burst."""
        budget.wait_for_minute(provider, max_wait)

    def _run_provider(self, target: str, target_type: str, provider: str, fresh: bool,
                      options: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict | None]:
        """One provider, passive-only, with cache + budget.  Returns (result entry, quota).
        options: adapter keyword arguments; results with options are cached under their own scope."""
        spec = PROVIDER_SPECS[provider]
        entry: dict[str, Any] = {"ok": False, "class": spec.traffic_class, "cached_at": None, "data": None, "error": None}
        reason = self._skip_reason(provider, target_type)
        if reason:
            entry["error"] = reason
            return entry, None

        write_scope = f"{provider}:passive" if provider in _PASSIVE_VARIANT_SCOPES else provider
        read_scopes: tuple[str, ...] = (provider, write_scope)
        if options:
            write_scope = f"{provider}:opts:" + json.dumps(options, sort_keys=True, separators=(",", ":"))
            read_scopes = (write_scope,)
        if not fresh:
            for scope in dict.fromkeys(read_scopes):
                hit = cache.get(target, scope)
                if hit:
                    payload, fetched_at = hit
                    entry.update(ok=not payload.get("error"), data=payload, cached_at=_iso(fetched_at),
                                 error=payload.get("error"))
                    return entry, budget.snapshot(provider)

        if self.enforce_budgets:
            self._wait_for_minute_budget(provider)
            verdict = budget.check(provider)
            if not verdict.allowed:
                entry["error"] = "budget_exhausted"
                entry["budget"] = {"window": verdict.window, "limit": verdict.limit,
                                   "used": verdict.used, "resets_at": verdict.resets_at}
                return entry, budget.snapshot(provider)

        payload = (self.manager.run_one(target, provider, passive_only=True, options=options) if options
                   else self.manager.run_one(target, provider, passive_only=True))  # redacted, counted
        error = payload.get("error") if isinstance(payload, dict) else "invalid_payload"
        if isinstance(payload, dict) and not error and not payload.get("transient"):
            cache.put(target, write_scope, payload)
        elif error and _has_list_data(payload):
            # Core data arrived but a sub-call failed: partial, not a failure.
            entry["partial_errors"] = {"error": str(error)[:200]}
            entry.update(ok=True, data=payload, error=None, partial=True)
            return entry, budget.snapshot(provider)
        entry.update(ok=not error, data=payload, error=error or None)
        return entry, budget.snapshot(provider)

    def lookup(self, target: str, providers: list[str] | str | None = None, defang: bool = False,
               offset: int = 0, limit: int = DEFAULT_LIST_CAP, fresh: bool = False, summary: bool = False,
               _tool: str = "lookup", _allowed: tuple[str, ...] | None = None,
               _options: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            self._refresh_keys()
            clean = refang(str(target or "").strip())
            if not clean:
                return self._envelope(_tool, target, error="empty_target")
            if _HASH_RE.match(clean) and _tool == "lookup":
                # A file hash: every malware source with a key, side by side.
                return self.file_lookup(clean.lower(), defang=defang, fresh=fresh)
            if _HASH_RE.match(clean):
                # A bare hex hash would otherwise be classified as a domain and sent to DNS providers.
                return self._envelope(_tool, clean.lower(), target_type="file",
                                      error="file_hash: lookup takes IPs, domains, URLs and ASNs; use vt_file for a "
                                            "file report or vt_relations for the hash's infrastructure")
            target_type, _ = classify_target(clean)
            warnings: list[str] = []
            names, skipped = self._resolve_providers(providers, target_type, warnings, _allowed)
            if not names:
                return self._envelope(_tool, clean, target_type=target_type, warnings=warnings, skipped=skipped,
                                      error="no_providers: none selected, configured or applicable")
            results: dict[str, Any] = {}
            quota: dict[str, Any] = {}
            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = {name: pool.submit(self._run_provider, clean, target_type, name, fresh,
                                             (_options or {}).get(name)) for name in names}
                for name, fut in futures.items():
                    try:
                        entry, q = fut.result()
                    except Exception as exc:
                        entry, q = {"ok": False, "class": PROVIDER_SPECS[name].traffic_class, "cached_at": None,
                                    "data": None, "error": str(exc)[:300]}, None
                    results[name] = entry
                    if q:
                        quota[name] = q
            found: list[dict[str, Any]] = []
            for name, entry in results.items():
                data, dropped = _collapse_low_value_rrsets(entry.get("data"))
                if dropped:
                    entry["data"] = data
                    entry["collapsed_rrtypes"] = dropped
                partial = {**entry.get("partial_errors", {}), **_partial_errors(data)}
                if partial:
                    entry["partial_errors"] = partial
                    warnings.extend(f"{name}: {k}: {v}" for k, v in partial.items())
                if entry.get("error"):
                    warnings.append(f"{name}: {entry['error']}")
                if entry.get("ok"):
                    found.extend(ent.extract(name, data, exclude=[clean, _host(clean)]))
            if target_type in ("domain", "url"):
                warnings.extend(_scope_warnings(_host(clean), results))
            entities = ent.dedupe(found)
            noise_block = noise.assess(_host(clean) if target_type in ("domain", "url") else clean,
                                       target_type, results)
            entities = noise.tag_entities(entities, _host(clean), noise_block)
            if noise_block.get("wildcard_dns_suspected"):
                warnings.append("wildcard DNS suspected: subdomain->IP links and random-label names are tagged "
                                "noise=wildcard_dns_suspected and listed last; evidence in noise.wildcard_evidence")
            junk = sum(1 for e in entities if e.get("noise") == "known_junk_domain")
            if junk:
                warnings.append(f"{junk} entities are on known-noise names (wildcard junk domains, IP-echo DNS, "
                                "scanner probe labels): tagged noise=known_junk_domain with noise_reason, listed last")
            if noise_block.get("geo_disagreement"):
                warnings.append(f"ASN disagreement: {noise_block['geo_disagreement']}")
            if noise_block.get("known_benign_scanner"):
                warnings.append(f"known benign scanner ({noise_block['known_benign_scanner_reason']}): abuse "
                                "reports and scan activity are expected for research scanners; not a threat actor")
            if noise_block.get("shared_infrastructure"):
                warnings.append(f"shared infrastructure ({noise_block['shared_infrastructure_reason']}): co-hosted "
                                "domains are not evidence of a relationship; tagged noise=shared_infrastructure")

            popularity = None
            if target_type in ("domain", "url") and not offset and _tool == "lookup":
                popularity = self._popularity(_host(clean))
                if popularity and popularity.get("ranked") and int(popularity.get("best_rank_30d") or 10**9) <= 10000:
                    warnings.append(f"popular domain (Tranco rank {popularity['rank']}): widely used sites are "
                                    "rarely the actor's own infrastructure; check for compromise or abuse instead")
            common = dict(target_type=target_type, entities=entities, warnings=warnings, quota=quota,
                          skipped=skipped, cap=limit, offset=offset, defang=defang, noise=noise_block)
            if not offset:
                # Provider verdicts in the provider's own terms; StealthOps does not rate indicators.
                from stealthops import flags as _flags
                common["flags"] = _flags.collect({n: e.get("data") for n, e in results.items() if e.get("ok")})
            if popularity is not None:
                common["popularity"] = popularity
            if target_type == "ip" and not offset:
                from stealthops import cloud_ranges
                hit = cloud_ranges.lookup(clean, wait=5.0)
                if hit and hit.get("basis") == "asn":
                    section = {"matches": [hit]}
                    self._engine(passive=True).add_cloud_regions(section)
                    rs = ((results.get("ripestat") or {}).get("data") or {}) if isinstance(results, dict) else {}
                    if rs.get("possible_leased_space"):
                        hit["possible_leased_space"] = True
                        if rs.get("leasing_note"):
                            hit["leasing_note"] = rs["leasing_note"]
                if hit:
                    common["cloud"] = hit
                    if hit.get("shared_platform"):
                        warnings.append(f"shared website platform ({cloud_ranges.match_label(hit)}): names co-hosted "
                                        "on this IP are unrelated sites")
                    elif not hit.get("cdn"):
                        warnings.append(f"cloud-hosted ({cloud_ranges.match_label(hit)}): cloud IPs are re-used "
                                        "by successive tenants; weigh names and history by date")
                from stealthops.enrichment.providers import torproject
                tor = torproject.check([clean])
                if tor.get("status") != "unavailable":
                    common["tor"] = (tor["matches"] or [{"ip": clean, "role": None}])[0]
                    if tor["matches"] and tor["matches"][0]["role"] == "exit":
                        warnings.insert(0, f"Tor exit relay: {torproject.EXIT_NOTE}")
            if offset:
                # Later pages: entities only.  Provider data came with offset=0
                # (and the providers were served from cache, so this cost nothing).
                return self._envelope(_tool, clean, results={}, results_omitted="offset > 0: provider data is "
                                      "returned only on the first page", **common)
            if summary:
                compact = {n: dict(e, data=_summarize_payload(e.get("data"))) for n, e in results.items()}
                return self._envelope(_tool, clean, results=compact, summary=True, **common)
            out = self._envelope(_tool, clean, results=results, **common)
            # Sub-calls (comove, file_lookup, malware_contacts...) read the rows themselves: never summarize them.
            if (self.max_result_bytes is not None and not _SUBCALL.get()
                    and len(json.dumps(out, default=str)) > self.max_result_bytes):
                compact = {n: dict(e, data=_summarize_payload(e.get("data"))) for n, e in results.items()}
                common["warnings"] = warnings + [
                    f"result exceeded {self.max_result_bytes // 1000} KB: provider data summarized (lists shown as "
                    "counts). Entities are complete and paged; call again with providers=[name] for one "
                    "provider's detail."]
                out = self._envelope(_tool, clean, results=compact, summary=True, **common)
            return out
        return self._safe(_tool, target, run)

    def dns_history(self, name: str, providers: list[str] | str | None = None, rrtype: str | None = None,
                    limit: int = DEFAULT_LIST_CAP, offset: int = 0, defang: bool = False,
                    fresh: bool = False, scope: str = "both", rrset_limit: int | None = None,
                    subdomain_limit: int | None = None) -> dict[str, Any]:
        """Passive DNS history.  For a domain, scope = "name" (the exact name's records), "subdomains"
        (names under it with their A/AAAA/CNAME history) or "both".  rrset_limit = DNSDB rrsets
        returned for the exact name (default DNSDB_RRSET_LIMIT or 25, up to 10000); SOA/HINFO rows
        never count against it and are reported in `dropped`.  rrtype ("NS" or "A,AAAA") makes DNSDB
        query only those types (one query each) and filters entities.  subdomain_limit = rows per
        subdomain query (default DNSDB_SUBDOMAIN_LIMIT or 60, up to 10000).  A query that timed
        out twice leaves a top-level "partial" warning.  limit/offset page entities."""
        default = not providers
        selection = providers or (["dnsdb"] if self.manager._keys.get("dnsdb") else ["mnemonic"])
        types = [t.strip().upper() for t in str(rrtype or "").replace(";", ",").split(",") if t.strip()]
        if scope not in ("both", "name", "subdomains"):
            return self._envelope("dns_history", name, error="invalid_scope: use both, name or subdomains")
        options: dict[str, Any] = {}
        if scope != "both":
            options["scope"] = scope
        if rrset_limit:
            options["limit"] = max(1, min(int(rrset_limit), 10000))
        if types:
            options["rrtypes"] = types
        if subdomain_limit:
            options["subdomain_limit"] = max(1, min(int(subdomain_limit), 10000))
        result = self.lookup(name, selection, defang=defang, offset=offset, limit=limit, fresh=fresh,
                             _tool="dns_history", _allowed=HISTORY_PROVIDERS,
                             _options={"dnsdb": options} if options else None)
        dnsdb_entry = (result.get("results") or {}).get("dnsdb") or {}
        if default and selection == ["dnsdb"] and dnsdb_entry.get("error") and not offset:
            # DNSDB failed (timeout, outage, budget): answer from Mnemonic instead of nothing.
            backup = self.lookup(name, ["mnemonic"], defang=defang, offset=offset, limit=limit, fresh=fresh,
                                 _tool="dns_history", _allowed=HISTORY_PROVIDERS)
            if not backup.get("error"):
                backup.setdefault("results", {})["dnsdb"] = dnsdb_entry
                backup.setdefault("warnings", []).insert(
                    0, f"dnsdb failed ({dnsdb_entry.get('error')}): Mnemonic passive DNS used instead")
                result = backup
        elif selection == ["mnemonic"] and default:
            result.setdefault("warnings", []).append(
                "no DNSDB key: Mnemonic passive DNS used (free, smaller coverage, anonymous quota)")
        dnsdb_data = ((result.get("results") or {}).get("dnsdb") or {}).get("data") or {}
        if isinstance(dnsdb_data, dict) and dnsdb_data.get("target_type") != "ip":
            dropped = dict(dnsdb_data.get("dropped_rrtypes") or {})
            for k, v in (((result.get("results") or {}).get("dnsdb") or {}).get("collapsed_rrtypes") or {}).items():
                dropped[k] = dropped.get(k, 0) + v
            result["dropped"] = dropped
            if dnsdb_data.get("rrset_limit_hit"):
                more = dnsdb_data.get("rrsets_not_returned")
                result.setdefault("warnings", []).append(
                    f"dnsdb: exact-name rrsets limited to {dnsdb_data.get('rrset_limit')}"
                    + (f" ({more} more not returned)" if more else "")
                    + ": pass rrset_limit (up to 10000) or rrtype to see the rest")
            if dnsdb_data.get("subdomain_limit_hit"):
                result.setdefault("warnings", []).append(
                    f"dnsdb: a subdomain query returned its limit of {dnsdb_data.get('subdomain_limit')} rows: "
                    "more subdomains or records may exist; pass subdomain_limit (up to 10000)")
            if dnsdb_data.get("typed_limit_hit"):
                hit = dnsdb_data["typed_limit_hit"]
                result.setdefault("warnings", []).append(
                    f"dnsdb: the {', '.join(hit.get('types') or [])} quer{'ies' if len(hit.get('types') or []) > 1 else 'y'} "
                    f"returned the maximum of {hit.get('limit')} rrsets: older records of that type may be "
                    "missing; pass a larger rrset_limit (up to 10000)")
            if dnsdb_data.get("fetch_limit_hit"):
                result.setdefault("warnings", []).append(
                    f"dnsdb: the exact-name query returned its maximum of {dnsdb_data['fetch_limit_hit']} rrsets "
                    "(mostly SOA churn): older records may be missing; rrtype (e.g. \"NS,MX,TXT\") queries "
                    "each type separately")
        if types and isinstance(result.get("entities"), list):
            rrtype = ",".join(types)
            want = types
            result["entities"] = [e for e in result["entities"]
                                  if any(t in str(r).upper().split() for t in want
                                         for r in e.get("relations", [e.get("relation", "")]))
                                  or e.get("relation") == "subdomain"]
            result["rrtype_filter"] = want
        return result

    # ------------------------------------------------------------ evidence store

    _LOCAL_ROUTE = {"mode": "local", "passive_only": True, "tor_verified": None, "fallback_used": False,
                    "network": "none: local store only (evidence / cases)"}

    # ------------------------------------------------------------ VirusTotal

    def _keyed_call(self, provider: str, fn: Callable[[str], dict[str, Any]], keys: list[str] | None = None,
                    retry_codes: tuple[str, ...] = ("401", "429")) -> dict[str, Any]:
        """One provider API call with budget + key rotation (next key on the HTTP codes in
        retry_codes); errors come back as payloads."""
        if keys is None and provider == "virustotal":
            keys = self.manager.ordered_keys(provider)  # most quota left first; budget from the keys' quota
        if self.enforce_budgets:
            self._wait_for_minute_budget(provider)
            verdict = budget.check(provider)
            if not verdict.allowed:
                return {"error": "budget_exhausted", "window": verdict.window, "resets_at": verdict.resets_at,
                        "limit": verdict.limit, "used": verdict.used, "limits_source": budget.limits_source(provider)}
        payload: dict[str, Any] = {"error": "missing_api_key"}
        for key in (keys if keys is not None else self.manager._keys.get(provider, [])):
            held = self.manager._quota_blocked(provider, key) if key else None
            if held:   # this key said "quota used up": not asked again before the reset
                payload = {"error": f"quota_used_up: the key answered 'quota used up' ({held.get('seen')}); "
                                    f"not asked again until {held.get('until_text')}. Add another key with set-key",
                           "quota_blocked_until": held.get("until_text")}
                continue
            payload = fn(key)
            calls = payload.get("calls_made") if isinstance(payload, dict) else None
            budget.record(provider, calls if isinstance(calls, int) and calls > 0 else 1)
            setattr(self._last_key, provider, key)
            err = str(payload.get("error") or "")
            if key:
                self.manager._note_quota(provider, key, err)
            if not any(f"http {code}" in err for code in retry_codes):
                break
        return redact_obj(payload, self._secrets())

    # ------------------------------------------------------------ registries

    def rdap_domain(self, domain: str, fresh: bool = False) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            clean = _host(refang(str(domain or "").strip()))
            if not clean or classify_target(clean)[0] != "domain":
                return self._envelope("rdap_domain", domain, error="not_a_domain")
            engine = self._engine(passive=True)
            hit = None if fresh else cache.get(clean, "mcp:rdap")
            if hit:
                # A cached record for a different registrable domain (e.g. the parent
                # zone, written before the registry-zone fix) is never served.
                try:
                    from stealthops import psl
                    want = (psl.registration_domain(clean) or "").lower()
                except Exception:
                    want = ""
                if want and str(hit[0].get("domain") or "").lower() not in ("", want):
                    hit = None
            cached_at = None
            if hit:
                record, fetched = hit
                cached_at = _iso(fetched)
            else:
                record = engine.whois_lookup(clean)
                record["_fetched_route_mode"] = self.route_mode
                if not record.get("whois_error"):
                    cache.put(clean, "mcp:rdap", record)
            registration, warnings = normalize_registration(record)
            found = []
            for ns in registration["name_servers"]:
                found.append(ent._entity("domain", ns, "rdap", "nameserver"))
            proxy = registration.get("privacy_proxy") or {}
            for email in registration["emails"]:
                item = ent._entity("email", email, "rdap", "registration contact email")
                if proxy and email == proxy.get("email"):
                    item["relation"] = "privacy-proxy contact email"
                    item["privacy_service"] = proxy.get("service")
                    item["privacy_proxy_id"] = proxy.get("id")
                found.append(item)
            if registration.get("registrar_url") and ent.classify(registration["registrar_url"]) == "url":
                found.append(ent._entity("url", registration["registrar_url"], "rdap", "registrar URL"))
            entry = {"ok": not record.get("whois_error"), "class": COLLECTOR_TRAFFIC_CLASSES["whois"],
                     "cached_at": cached_at, "data": registration, "error": record.get("whois_error")}
            route = self._route(passive=True, category="registry")
            fetched_mode = record.get("_fetched_route_mode")
            if cached_at and fetched_mode:
                # Served from cache: report how the registries were queried back then.
                route["registry_via_tor"] = route["tor_routed"] = "registry" in TOR_CATEGORIES.get(fetched_mode, frozenset())
                route["cached_fetch_mode"] = fetched_mode
            elif cached_at:
                route["registry_via_tor"] = route["tor_routed"] = None
                route["cached_fetch_mode"] = "unknown (cached before v1.1.30)"
            if not route["tor_routed"]:
                route["note"] = "registries only (never the target); start the server with --mode strict to route RDAP through Tor"
            return self._envelope("rdap_domain", clean, target_type="domain", results={"rdap": entry},
                                  entities=ent.dedupe(found), warnings=warnings, route=route,
                                  cap=MAX_LIST_CAP, result_cap=MAX_LIST_CAP)
        return self._safe("rdap_domain", domain, run)

    def _route(self, passive: bool, category: str | None = None, mode: str | None = None) -> dict[str, Any]:
        mode = mode or self.route_mode
        engine = self._engine(passive, mode)
        return {"mode": mode, "passive_only": passive,
                "tor_routed": engine.uses_tor(category) if category else None,
                "registry_via_tor": "registry" in TOR_CATEGORIES.get(mode, frozenset()),
                "tor_verified": None, "fallback_used": False}
