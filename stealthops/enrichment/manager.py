"""EnrichmentManager and provider registry for StealthOps."""

from __future__ import annotations

import contextvars
import dataclasses
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from .providers import (
    abusech,
    hybridanalysis,
    triage,
    mnemonic,
    torproject,
    abuseipdb,
    censys,
    crtsh,
    dnsdb,
    dnsdumpster,
    greynoise,
    ipinfo,
    malpedia,
    mxtoolbox,
    otx,
    peeringdb,
    ripestat,
    securitytrails,
    shodan,
    spamhaus,
    spur,
    urlscan,
    validin,
    viewdns,
    virustotal,
    wayback,
)
from .providers._shared import _PASSIVE_ONLY, classify_target, is_quota_error

from stealthops.utils import expand_secret, redact, redact_obj, secret_values_from_env

# Traffic classes (who can observe a lookup):
#   passive-third-party  only the provider sees it; the target cannot
#   resolver             the provider resolves names live, so the target's
#                        authoritative nameservers are queried (by the provider)
#   active-target        sends traffic to the target itself (no provider does)
TRAFFIC_CLASSES = ("passive-third-party", "resolver", "active-target")

# Max simultaneous lookups per provider across all threads in this process.
# Censys answers HTTP 429 "too many active requests" past the organization's concurrency
# (1 on Free/Starter, more on paid tiers; a timed-out request keeps its slot); the
# others have per-second/minute limits that bursts trip.  Unlisted = unlimited.
ENRICHMENT_WORKERS = 8  # providers in flight at once for one target
VT_QUOTA_TTL = 600      # VirusTotal key quota (free call) re-read after 10 minutes
PROVIDER_CONCURRENCY: dict[str, int] = {
    "censys": 3, "shodan": 1, "securitytrails": 1, "validin": 1, "virustotal": 2, "dnsdb": 2,
}
_PROVIDER_SEMAPHORES = {name: threading.BoundedSemaphore(n) for name, n in PROVIDER_CONCURRENCY.items()}
# Retry the same key on a transient 429 before moving on to the next key.
RATE_LIMIT_RETRY_DELAYS = (1.5, 4.0)
_TRANSIENT_429_MARKERS = ("http 429", "too many", "rate limit", "concurrent")
TRAFFIC_CLASS_SHORT = {"passive-third-party": "passive", "resolver": "resolver", "active-target": "active"}

_PROVIDER_ADAPTERS = {
    "virustotal": virustotal,
    "shodan": shodan,
    "censys": censys,
    "spur": spur,
    "viewdns": viewdns,
    "mxtoolbox": mxtoolbox,
    "abuseipdb": abuseipdb,
    "ipinfo": ipinfo,
    "greynoise": greynoise,
    "otx": otx,
    "dnsdumpster": dnsdumpster,
    "dnsdb": dnsdb,
    "urlscan": urlscan,
    "securitytrails": securitytrails,
    "spamhaus": spamhaus,
    "ripestat": ripestat,
    "wayback": wayback,
    "peeringdb": peeringdb,
    "abusech": abusech,
    "hybridanalysis": hybridanalysis,
    "triage": triage,
    "malpedia": malpedia,
    "mnemonic": mnemonic,
    "torproject": torproject,
    "crtsh": crtsh,
    "validin": validin,
}


def target_types_label(types: list[str] | tuple[str, ...]) -> str:
    """('ip', 'domain', 'url', 'asn') -> 'IP · Domain · URL · ASN' (spec order, display case)."""
    return " · ".join(t.upper() if t in ("ip", "url", "asn") else t.capitalize() for t in types)


def _key_cell(value: str, source: str) -> str:
    """'••••abcd keys.env' / '••••abcd +1 environment' (last 4 characters of the first key only)."""
    keys = [k.strip() for k in str(value).split(",") if k.strip()]
    if not keys:
        return "—"
    first = keys[0]
    cell = "••••" + (first[-4:] if len(first) > 4 else "")
    if len(keys) > 1:
        cell += f" +{len(keys) - 1}"
    return f"{cell} {source}".rstrip()


def key_help_lines(width: int = 100) -> list[str]:
    """How to add keys, for the `providers` table (console and --providers)."""
    lines = ["  Add or change keys: 'set-key' (guided) or 'set-key <provider> <key>' in the console,",
             "  'stealthops --set-key <provider> <key>' from a shell."]
    try:
        from stealthops.keystore import precedence_lines
        lines.extend(precedence_lines(width))
    except Exception:
        lines.append("  Environment variables work too; keys.env wins when both are set.")
    lines.append("  Key column: the variable to set when a provider has no key (opt. = optional key).")
    lines.append("  Censys also needs the organization ID: set-key censys_org <uuid> (or CENSYS_ORGANIZATION_ID).")
    return lines


def _iso(epoch: float | None) -> str:
    """UTC ISO time of a quota reading (now when epoch is None)."""
    from datetime import datetime, timezone
    when = datetime.fromtimestamp(epoch, timezone.utc) if epoch else datetime.now(timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    display_name: str
    env_vars: tuple[str, ...]
    adapter_ready: bool
    target_types: tuple[str, ...]
    # opt_in: never included in "all" / "all-enabled" (scarce-quota providers);
    # only runs when named explicitly (e.g. `vl <target>`).
    opt_in: bool = False
    # personal_only: licence is single-user — unavailable in SERVER_MODE and
    # TRAINING_MODE regardless of which keys are configured.
    personal_only: bool = False
    # Who can observe the lookup (see TRAFFIC_CLASSES).  Passive-only runs skip
    # anything that isn't "passive-third-party".
    traffic_class: str = "passive-third-party"
    # fallback_for: a free source that "all" runs only when none of these providers has a key
    # (it still runs when named).  Mnemonic passive DNS stands in for DNSDB.
    fallback_for: tuple[str, ...] = ()
    # Primary kind of intelligence (a key of INTEL_TYPES): groups the `providers` table and the
    # README provider table.  One home per provider; the README's "What it covers" lists overlaps.
    intel_type: str = ""
    # Shorter name for the `providers` table when display_name doesn't fit its column.
    short_name: str = ""


# Kinds of intelligence, in investigation order (label used by `providers` and the README).
INTEL_TYPES: dict[str, str] = {
    "pdns": "Passive DNS and DNS history",
    "registration": "Registration and WHOIS",
    "mail": "Mail",
    "network": "Network and routing",
    "scanning": "Scanning and fingerprints",
    "web": "Certificates and web history",
    "reputation": "Reputation and abuse",
    "malware": "Malware and sandboxes",
    "anonymity": "Anonymity and proxies",
}

# Within a type, most useful first (the order `providers` lists them in).
_PROVIDER_INTEL_TYPES: dict[str, str] = {
    "dnsdb": "pdns", "mnemonic": "pdns", "securitytrails": "pdns", "dnsdumpster": "pdns", "validin": "pdns",
    "viewdns": "registration",
    "mxtoolbox": "mail",
    "ripestat": "network", "peeringdb": "network", "ipinfo": "network",
    "shodan": "scanning", "censys": "scanning",
    "crtsh": "web", "wayback": "web", "urlscan": "web",
    "virustotal": "reputation", "abuseipdb": "reputation", "greynoise": "reputation", "otx": "reputation",
    "spamhaus": "reputation",
    "abusech": "malware", "hybridanalysis": "malware", "triage": "malware", "malpedia": "malware",
    "spur": "anonymity", "torproject": "anonymity",
}


PROVIDER_SPECS: dict[str, ProviderSpec] = {
    "virustotal": ProviderSpec("virustotal", "VirusTotal", ("VIRUSTOTAL_API_KEY", "VT_API_KEY"), True, ("ip", "domain", "url")),
    "shodan": ProviderSpec("shodan", "Shodan", ("SHODAN_API_KEY",), True, ("ip", "asn", "domain")),
    "censys": ProviderSpec("censys", "Censys", ("CENSYS_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET"), True, ("ip", "domain", "url", "asn")),
    "spur": ProviderSpec("spur", "Spur", ("SPUR_API_KEY",), True, ("ip",)),
    "viewdns": ProviderSpec("viewdns", "ViewDNS", ("VIEWDNS_API_KEY",), True, ("ip", "domain", "url")),
    # Live DNS/MX/SPF/DMARC/PTR checks: MXToolbox queries the target's nameservers.
    "mxtoolbox": ProviderSpec("mxtoolbox", "MXToolbox", ("MXTOOLBOX_API_KEY",), True, ("ip", "domain", "url"), traffic_class="resolver"),
    "abuseipdb": ProviderSpec("abuseipdb", "AbuseIPDB", ("ABUSEIPDB_API_KEY",), True, ("ip",)),
    "ipinfo": ProviderSpec("ipinfo", "IPinfo", (), True, ("ip",)),
    "greynoise": ProviderSpec("greynoise", "GreyNoise", ("GREYNOISE_API_KEY",), True, ("ip", "asn")),
    "otx": ProviderSpec("otx", "AlienVault OTX", ("ALIENVAULT_API_KEY",), True, ("ip", "domain")),
    # DNSDumpster's developer docs describe the API as serving "our databases" (stored scan data), not
    # live resolution of the queried domain, so it stays passive-third-party (reviewed v1.1.35).
    "dnsdumpster": ProviderSpec("dnsdumpster", "DNSDumpster", ("DNSDUMPSTER_API_KEY",), True, ("domain", "url")),
    "dnsdb": ProviderSpec("dnsdb", "DNSDB", ("DNSDB_API_KEY",), True, ("ip", "domain", "url")),
    "urlscan": ProviderSpec("urlscan", "urlscan.io", ("URLSCAN_API_KEY",), True, ("ip", "domain", "url")),
    "securitytrails": ProviderSpec("securitytrails", "SecurityTrails", ("SECURITYTRAILS_API_KEY",), True, ("domain", "url")),
    "spamhaus": ProviderSpec("spamhaus", "Spamhaus DROP", (), True, ("ip", "asn")),
    "ripestat": ProviderSpec("ripestat", "RIPEstat", (), True, ("ip", "asn")),
    "wayback": ProviderSpec("wayback", "Wayback Machine", (), True, ("domain",)),
    # Certificate transparency (crt.sh): slow (5-30 s) but free and never touches the target.
    "crtsh": ProviderSpec("crtsh", "crt.sh (CT logs)", (), True, ("domain", "url")),
    # PeeringDB: keyless (optional PEERINGDB_API_KEY read by the adapter); network type, IXPs, facilities.
    "peeringdb": ProviderSpec("peeringdb", "PeeringDB", (), True, ("asn",)),
    "abusech": ProviderSpec("abusech", "abuse.ch (ThreatFox, URLhaus, Feodo)", ("ABUSECH_API_KEY",), True,
                            ("ip", "domain", "url"), short_name="abuse.ch"),
    # Samples whose sandbox run contacted the domain/IP (search only, nothing submitted).
    "hybridanalysis": ProviderSpec("hybridanalysis", "Hybrid Analysis", ("HYBRIDANALYSIS_API_KEY",), True,
                                   ("ip", "domain", "url")),
    # Recorded Future Triage (tria.ge): samples whose analysis contacted it; triage_file for hashes.
    "triage": ProviderSpec("triage", "Triage (tria.ge)", ("TRIAGE_API_KEY",), True, ("ip", "domain", "url")),
    # Malware family / actor reference (no indicator search): on demand only (malware_family, threat_actor);
    # public answers need no key, a registered key adds sample lookups and TLP green/amber YARA rules.
    "malpedia": ProviderSpec("malpedia", "Malpedia", (), True, (), opt_in=True),
    # Keyless passive DNS with a small anonymous quota: only when DNSDB has no key (or named).
    "mnemonic": ProviderSpec("mnemonic", "Mnemonic pDNS", (), True, ("ip", "domain", "url"),
                             fallback_for=("dnsdb",)),
    # Tor exit list + Onionoo relay list, matched locally (one details call on a match).
    "torproject": ProviderSpec("torproject", "Tor relays", (), True, ("ip",)),
    "validin": ProviderSpec(
        "validin", "Validin", ("VALIDIN_API_KEY",), True, ("ip", "domain"),
        opt_in=True, personal_only=True,
    ),
}

PROVIDER_SPECS = {name: dataclasses.replace(spec, intel_type=_PROVIDER_INTEL_TYPES[name])
                  for name, spec in PROVIDER_SPECS.items()}


def providers_by_intel_type() -> list[tuple[str, list[str]]]:
    """[(type label, [provider names, most useful first])] in INTEL_TYPES order."""
    return [(label, [n for n, t in _PROVIDER_INTEL_TYPES.items() if t == key and n in PROVIDER_SPECS])
            for key, label in INTEL_TYPES.items()]


# Keys a keyless provider uses when present (higher rate limits): never required, never block a run,
# but picked up like keys (keys.env, Windows user environment) and redacted from output.
OPTIONAL_KEY_ENV: dict[str, str] = {"peeringdb": "PEERINGDB_API_KEY", "ipinfo": "IPINFO_API_KEY",
                                    "mnemonic": "MNEMONIC_API_KEY", "malpedia": "MALPEDIA_API_KEY"}

PROVIDER_ALIASES: dict[str, str] = {
    "vt": "virustotal",
    "virustotal": "virustotal",
    "shodan": "shodan",
    "sh": "shodan",
    "censys": "censys",
    "cs": "censys",
    "spur": "spur",
    "sr": "spur",
    "viewdns": "viewdns",
    "vd": "viewdns",
    "mxtoolbox": "mxtoolbox",
    "mx": "mxtoolbox",
    "abuseipdb": "abuseipdb",
    "ab": "abuseipdb",
    "greynoise": "greynoise",
    "gn": "greynoise",
    "dnsdumpster": "dnsdumpster",
    "dd": "dnsdumpster",
    "dnsdb": "dnsdb",
    "ddb": "dnsdb",
    "urlscan": "urlscan",
    "us": "urlscan",
    "securitytrails": "securitytrails",
    "st": "securitytrails",
    "spamhaus": "spamhaus",
    "sp": "spamhaus",
    "ripestat": "ripestat",
    "rs": "ripestat",
    "ipinfo": "ipinfo",
    "ii": "ipinfo",
    "otx": "otx",
    "wayback": "wayback",
    "wb": "wayback",
    "ar": "wayback",
    "validin": "validin",
    "vl": "validin",
    "crtsh": "crtsh",
    "crt": "crtsh",
    "peeringdb": "peeringdb",
    "pdb": "peeringdb",
    "malpedia": "malpedia",
    "mp": "malpedia",
    "abusech": "abusech",
    "ach": "abusech",
    "hybridanalysis": "hybridanalysis",
    "hybrid": "hybridanalysis",
    "ha": "hybridanalysis",
    "triage": "triage",
    "tg": "triage",
    "mnemonic": "mnemonic",
    "mn": "mnemonic",
    "torproject": "torproject",
    "torrelay": "torproject",
    "tr": "torproject",
}

SELECTION_ALIAS_TOKENS = {"all-enabled"}


def _env_on(name: str) -> bool:
    return str(os.environ.get(name, "")).strip().lower() not in {"", "0", "false", "no", "off"}


def hosted_mode() -> bool:
    """True when running as a shared deployment (SERVER_MODE or TRAINING_MODE)."""
    return _env_on("SERVER_MODE") or _env_on("TRAINING_MODE")


def provider_available_in_mode(provider: str) -> bool:
    spec = PROVIDER_SPECS.get(provider)
    return bool(spec) and not (spec.personal_only and hosted_mode())


def parse_enrichment_selection(raw: str) -> list[str]:
    text = str(raw or "").strip().lower()
    if not text or text in {"off", "none"}:
        return []
    if text in {"all", "all-enabled"}:
        return ["all-enabled"]
    tokens: list[str] = []
    for part in text.replace(";", ",").split(","):
        candidate = part.strip()
        if not candidate:
            continue
        mapped = PROVIDER_ALIASES.get(candidate, candidate)
        if (mapped in PROVIDER_SPECS or mapped in SELECTION_ALIAS_TOKENS) and mapped not in tokens:
            tokens.append(mapped)
    return tokens


def selection_to_csv(values: list[str]) -> str:
    out: list[str] = []
    for value in values:
        mapped = PROVIDER_ALIASES.get(str(value).strip().lower(), str(value).strip().lower())
        if (mapped in PROVIDER_SPECS or mapped in SELECTION_ALIAS_TOKENS) and mapped not in out:
            out.append(mapped)
    return ",".join(out) if out else "off"


class EnrichmentManager:
    def __init__(self, key_overrides: dict[str, str] | None = None, enforce_budgets: bool | None = None) -> None:
        # Per-user keys (SERVER_MODE) have their own quotas: the per-machine ledger
        # counts them but must not block one user because of another.
        self.enforce_budgets = (not key_overrides) if enforce_budgets is None else bool(enforce_budgets)
        self._keys = self._load_keys()
        if key_overrides:
            for provider, raw_key in key_overrides.items():
                if provider in PROVIDER_SPECS and str(raw_key).strip():
                    if provider == "censys":
                        self._keys[provider] = [f"pat:{v}" for v in self._split_env_values(raw_key)]
                    else:
                        self._keys[provider] = self._split_env_values(raw_key)
        self._usage_lock = threading.Lock()
        self._usage: dict[str, dict[str, int]] = {
            name: {"attempts": 0, "success": 0, "errors": 0}
            for name in PROVIDER_SPECS
        }

    @staticmethod
    def _split_env_values(raw: str) -> list[str]:
        values: list[str] = []
        for item in str(raw or "").split(","):
            candidate = item.strip()
            if candidate and candidate not in values:
                values.append(candidate)
        return values

    @classmethod
    def _load_keys(cls) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for name, spec in PROVIDER_SPECS.items():
            if name == "censys":
                api_key = str(os.environ.get("CENSYS_API_KEY", "")).strip()
                api_id = str(os.environ.get("CENSYS_API_ID", "")).strip()
                api_secret = str(os.environ.get("CENSYS_API_SECRET", "")).strip()
                if api_key:
                    out[name] = [f"pat:{value}" for value in cls._split_env_values(api_key)]
                elif api_id and api_secret:
                    out[name] = [f"basic:{api_id}:{api_secret}"]
                continue
            for env_name in spec.env_vars:
                values = cls._split_env_values(os.environ.get(env_name, ""))
                if values:
                    out[name] = values
                    break
        return out

    def reload_keys(self) -> None:
        """Re-read keys from os.environ without resetting usage counters."""
        self._keys = self._load_keys()

    def secret_values(self) -> set[str]:
        """Every key this manager could send, plus secret-looking env values."""
        values = secret_values_from_env()
        for name in OPTIONAL_KEY_ENV.values():
            for key in str(os.environ.get(name) or "").split(","):
                if key.strip():
                    values |= expand_secret(key.strip())
        for keys in self._keys.values():
            for key in keys:
                values |= expand_secret(key)
        return values

    def _redacted(self, payload: Any) -> Any:
        return redact_obj(payload, self.secret_values())

    def _error_payload(self, exc: BaseException) -> dict[str, Any]:
        return {"error": redact(str(exc), self.secret_values())}

    @staticmethod
    def passive_allowed(provider: str) -> bool:
        spec = PROVIDER_SPECS.get(provider)
        return bool(spec) and spec.traffic_class == "passive-third-party"

    def usage_snapshot(self) -> dict[str, dict[str, int]]:
        with self._usage_lock:
            return {name: dict(counters) for name, counters in self._usage.items()}

    def provider_status(self) -> dict[str, dict[str, Any]]:
        usage = self.usage_snapshot()
        status: dict[str, dict[str, Any]] = {}
        for name, spec in PROVIDER_SPECS.items():
            env_var = ""
            for env_name in spec.env_vars:
                if os.environ.get(env_name):
                    env_var = env_name
                    break
            status[name] = {
                "display_name": spec.display_name,
                "has_key": self._provider_accessible(name),
                "source": env_var or (spec.env_vars[0] if spec.env_vars else ""),
                "adapter_ready": spec.adapter_ready,
                "opt_in": spec.opt_in,
                "target_types": list(spec.target_types),
                "traffic_class": spec.traffic_class,
                "usage": usage.get(name, {"attempts": 0, "success": 0, "errors": 0}),
            }
        return status

    def readiness(self) -> tuple[int, int]:
        """(providers usable now, providers available in this mode) for the console banner."""
        names = [n for n in PROVIDER_SPECS if provider_available_in_mode(n)]
        return sum(1 for n in names if self._provider_accessible(n)), len(names)

    def format_provider_status_lines(self, use_color: bool = True, key_data: dict | None = None) -> list[str]:

        def _c(text: str, code: str) -> str:
            return f"\033[{code}m{text}\033[0m" if use_color else text

        # Build provider → shortest alias map (the provider's own name only when it's short enough
        # to be the alias people type, e.g. otx)
        short_alias: dict[str, str] = {}
        for alias, prov in PROVIDER_ALIASES.items():
            if prov in PROVIDER_SPECS and (alias != prov or len(alias) <= 5):
                if prov not in short_alias or len(alias) < len(short_alias[prov]):
                    short_alias[prov] = alias

        C_NAME, C_ALIAS, C_TARGETS, C_CLASS, C_STATUS, C_KEY, C_CALLS = 20, 5, 23, 8, 12, 24, 5

        hdr = (
            f"  {_c('Provider'.ljust(C_NAME), '1;97')}"
            f"  {_c('Alias'.ljust(C_ALIAS), '1;97')}"
            f"  {_c('Targets'.ljust(C_TARGETS), '1;97')}"
            f"  {_c('Class'.ljust(C_CLASS), '1;97')}"
            f"  {_c('Status'.ljust(C_STATUS), '1;97')}"
            f"  {_c('Key'.ljust(C_KEY), '1;97')}"
            f"  {_c('Calls'.rjust(C_CALLS), '1;97')}"
        )
        sep = (
            f"  {_c('─' * C_NAME, '90')}"
            f"  {_c('─' * C_ALIAS, '90')}"
            f"  {_c('─' * C_TARGETS, '90')}"
            f"  {_c('─' * C_CLASS, '90')}"
            f"  {_c('─' * C_STATUS, '90')}"
            f"  {_c('─' * C_KEY, '90')}"
            f"  {_c('─' * C_CALLS, '90')}"
        )
        lines = ["", hdr, sep]

        status_map = self.provider_status()
        ordered: list[str | tuple[str]] = []
        for label, names in providers_by_intel_type():
            if names:
                ordered.append((label,))
                ordered.extend(names)
        for entry in ordered:
            if isinstance(entry, tuple):
                lines.append(f"  {_c(entry[0], '1;36')}")
                continue
            name = entry
            item = status_map.get(name, {})
            has_key = item.get("has_key", False)
            display = item.get("display_name", name)
            target_label = target_types_label(item.get("target_types", []))
            alias_str = short_alias.get(name, "—")
            calls = item.get("usage", {}).get("attempts", 0)
            calls_str = str(calls) if calls else "—"

            spec = PROVIDER_SPECS[name]
            optional_var = OPTIONAL_KEY_ENV.get(name) if not spec.env_vars else None
            kd = (key_data or {}).get(name)
            if kd and kd.get("value"):
                key_str = _key_cell(kd["value"], kd.get("source_label") or "")
            elif kd:
                key_str = ("opt. " if kd.get("optional") else "") + str(kd.get("env_var") or "")
            elif not spec.env_vars and not optional_var:
                key_str = "(no key required)"
            elif optional_var:
                value = os.environ.get(optional_var, "")
                key_str = _key_cell(value, "") if value else f"opt. {optional_var}"
            else:
                raw_keys = self._keys.get(name, [])
                key_str = _key_cell(",".join(raw_keys), "") if raw_keys else spec.env_vars[0]

            if len(display) > C_NAME and PROVIDER_SPECS[name].short_name:
                display = PROVIDER_SPECS[name].short_name
            name_col   = display[:C_NAME].ljust(C_NAME)
            alias_col  = alias_str[:C_ALIAS].ljust(C_ALIAS)
            target_col = target_label[:C_TARGETS].ljust(C_TARGETS)
            class_col  = TRAFFIC_CLASS_SHORT.get(spec.traffic_class, spec.traffic_class)[:C_CLASS].ljust(C_CLASS)
            if not provider_available_in_mode(name):
                status_text = "○ personal"
            elif has_key and spec.opt_in:
                status_text = "● on demand"
            else:
                status_text = "● available" if has_key else "○ no key"
            status_col = status_text.ljust(C_STATUS)
            key_col    = key_str[:C_KEY].ljust(C_KEY)
            calls_col  = calls_str.rjust(C_CALLS)

            color = "32" if has_key else "90"
            row = (
                f"  {_c(name_col, color)}"
                f"  {_c(alias_col, color)}"
                f"  {_c(target_col, color)}"
                f"  {_c(class_col, color)}"
                f"  {_c(status_col, color)}"
                f"  {_c(key_col, color)}"
                f"  {_c(calls_col, color)}"
            )
            lines.append(row)

        if any(PROVIDER_SPECS[n].opt_in for n in PROVIDER_SPECS):
            lines.append("")
            lines.append(_c("  ● on demand = excluded from 'all'/bulk; run by alias (e.g. vl <target>)", "90"))
        lines.append(_c("  Class: passive = only the provider sees it; resolver = provider queries the"
                        " target's nameservers (skipped by --passive-only)", "90"))
        lines.extend(self._budget_lines(_c))
        lines.append("")
        if os.environ.get("SERVER_MODE"):
            lines.append(_c("  SERVER_MODE: keys are per user, set on the web settings page (/settings).", "90"))
        else:
            import shutil
            lines.extend(_c(line, "90") for line in key_help_lines(min(120, shutil.get_terminal_size((100, 24)).columns)))
        lines.append("")
        return lines

    def _budget_lines(self, _c: Any) -> list[str]:
        """Budget usage for providers with limits (one ledger for console, CLI, web and MCP)."""
        from stealthops import budget
        rows = []
        for name in sorted(set(PROVIDER_SPECS) | set(budget.DEFAULT_LIMITS)):
            limits = budget.limits_for(name)
            if not limits:
                continue
            used = budget.usage(name)
            parts = [f"{window} {used.get(window, 0)}/{limit}" for window, limit in limits.items()]
            full = any(used.get(window, 0) >= limit for window, limit in limits.items())
            rows.append(f"  {name:<22}{' · '.join(parts)}" + ("  (limit reached)" if full else ""))
        if not rows:
            return []
        state = ("enforced in every mode" if self.enforce_budgets and budget.enforcement_enabled()
                 else "counted only (enforcement off)")
        return ["", _c(f"  Budgets ({state}; override with STEALTHOPS_BUDGET_<PROVIDER>=day=..,month=..|off):", "1;97"),
                *[_c(r, "90") for r in rows]]

    def format_quota_lines(self) -> list[str]:
        lines = ["Enrichment Usage (session):"]
        for name in sorted(PROVIDER_SPECS.keys()):
            usage = self.usage_snapshot().get(name, {})
            lines.append(
                f"- {name}: attempts={usage.get('attempts', 0)}, success={usage.get('success', 0)}, errors={usage.get('errors', 0)}"
            )
        lines.append("Note: counts are local session counters, not provider account totals.")
        return lines

    def _fallback_covered(self, name: str) -> bool:
        """A fallback provider whose paid counterpart has a key: left out of "all"."""
        return any(self._provider_accessible(other) for other in PROVIDER_SPECS[name].fallback_for)

    def resolve_requested(self, raw: str) -> list[str]:
        parsed = parse_enrichment_selection(raw)
        if not parsed:
            return []
        resolved: list[str] = []
        for token in parsed:
            if token == "all-enabled":
                candidates = [
                    name for name in sorted(PROVIDER_SPECS.keys())
                    if self._provider_accessible(name) and not PROVIDER_SPECS[name].opt_in
                    and not self._fallback_covered(name)
                ]
            elif self._provider_accessible(token):
                candidates = [token]
            else:
                candidates = []
            for name in candidates:
                if name not in resolved:
                    resolved.append(name)
        return resolved

    def run(self, target: str, raw_selection: str, passive_only: bool = False) -> dict[str, Any]:
        token = _PASSIVE_ONLY.set(bool(passive_only))
        try:
            return self._run(target, raw_selection, bool(passive_only))
        finally:
            _PASSIVE_ONLY.reset(token)

    def _run(self, target: str, raw_selection: str, passive_only: bool) -> dict[str, Any]:
        requested = parse_enrichment_selection(raw_selection)
        if not requested:
            return {"enabled": False, "selection": [], "providers": {}}
        target_type, normalized_target = classify_target(target)

        resolved = self.resolve_requested(raw_selection)
        out: dict[str, Any] = {
            "enabled": True,
            "target": normalized_target,
            "selection": requested,
            "resolved": resolved,
            "target_type": target_type,
            "providers": {},
            "skipped": [],
        }
        for provider in requested:
            if provider in SELECTION_ALIAS_TOKENS:
                continue
            if provider not in resolved:
                reason = "missing_api_key" if provider_available_in_mode(provider) else "disabled_in_hosted_mode"
                out["skipped"].append({"provider": provider, "reason": reason})

        runnable: list[tuple[str, list[str]]] = []
        for provider in resolved:
            if not self._provider_supports_target(provider, target_type):
                out["skipped"].append({
                    "provider": provider,
                    "reason": "unsupported_target_type",
                    "target_type": target_type,
                })
                continue
            if passive_only and not self.passive_allowed(provider):
                out["skipped"].append({"provider": provider, "reason": "not_passive"})
                continue
            keys = self._keys.get(provider, [])
            if self._provider_requires_key(provider) and not keys:
                out["skipped"].append({"provider": provider, "reason": "missing_api_key"})
                continue
            runnable.append((provider, self.ordered_keys(provider)))

        def one(provider: str, keys: list[str]) -> dict[str, Any]:
            blocked = self._budget_gate(provider)
            if blocked:
                return blocked
            try:
                payload = self._run_provider_with_fallback(provider, target, keys)
                payload = self._redacted(self._with_summary(provider, payload))
                self._record_usage(provider, error=bool(payload.get("error")), calls=payload.get("calls_made", 1))
                return payload
            except Exception as exc:
                self._record_usage(provider, error=True)
                return self._error_payload(exc)

        # Providers run side by side (each one is a remote API; slow ones such as crt.sh or the
        # Wayback CDX no longer add up).  Per-provider semaphores and budget gates still apply.
        # Each task gets a copy of this context so the passive-only ContextVar reaches the adapter.
        if len(runnable) <= 1:
            results = [one(p, k) for p, k in runnable]
        else:
            with ThreadPoolExecutor(max_workers=min(ENRICHMENT_WORKERS, len(runnable))) as pool:
                futures = [pool.submit(contextvars.copy_context().run, one, p, k) for p, k in runnable]
                results = [f.result() for f in futures]
        for (provider, _), payload in zip(runnable, results):
            out["providers"][provider] = payload
        if passive_only:
            out["passive_only"] = True
        return out

    @staticmethod
    def _provider_supports_target(provider: str, target_type: str) -> bool:
        spec = PROVIDER_SPECS.get(provider)
        if not spec:
            return False
        return target_type in spec.target_types

    @staticmethod
    def _provider_requires_key(provider: str) -> bool:
        spec = PROVIDER_SPECS.get(provider)
        if not spec:
            return True
        return bool(spec.env_vars)

    def _provider_accessible(self, provider: str) -> bool:
        if not provider_available_in_mode(provider):
            return False
        if not self._provider_requires_key(provider):
            return True
        return bool(self._keys.get(provider))

    def _with_summary(self, provider: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            return payload
        if payload.get("summary"):
            return payload
        if payload.get("error"):
            payload["summary"] = f"{provider}: error"
            return payload
        adapter = _PROVIDER_ADAPTERS.get(provider)
        if adapter and hasattr(adapter, "summary"):
            s = adapter.summary(payload)
            if s:
                payload["summary"] = s
                return payload
        payload["summary"] = f"{provider}: ok"
        return payload

    def vt_accounts(self, fresh: bool = False) -> list[dict[str, Any]]:
        """Quota per configured VirusTotal key, by 0-based index (cached VT_QUOTA_TTL per key under a
        hash of the key; the key is never returned)."""
        import hashlib
        from stealthops import cache
        out: list[dict[str, Any]] = []
        for i, key in enumerate(self._keys.get("virustotal", [])):
            ck = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
            hit = None if fresh else cache.get(ck, "vt:quota", ttl=VT_QUOTA_TTL)
            if hit:
                info = dict(hit[0], read_at=_iso(hit[1]))
            else:
                info = self._redacted(virustotal.quotas(key))
                if not info.get("error"):
                    cache.put(ck, "vt:quota", info)
                    info["read_at"] = _iso(None)
            out.append({"index": i, **info})
        return out

    def ordered_keys(self, provider: str) -> list[str]:
        """Keys in the order to try them.  VirusTotal: the key with the most daily quota left first
        (a used-up key last, so it doesn't cost a refused request per lookup), and the budget follows
        the keys' own quotas unless STEALTHOPS_BUDGET_VIRUSTOTAL is set."""
        keys = list(self._keys.get(provider, []))
        if provider != "virustotal" or not keys or not self.enforce_budgets:
            return keys
        try:
            accounts = self.vt_accounts()
        except Exception:
            return keys
        self._vt_budget_sync(accounts)
        left = {a["index"]: max(0, a["daily_allowed"] - a["daily_used"]) for a in accounts
                if isinstance(a.get("daily_allowed"), int) and isinstance(a.get("daily_used"), int)}
        order = sorted(range(len(keys)), key=lambda i: (0 if left.get(i, 1) > 0 else 1, -left.get(i, 0), i))
        return [keys[i] for i in order]

    @staticmethod
    def _vt_budget_sync(accounts: list[dict[str, Any]]) -> None:
        """Day limit = calls already counted today + quota the keys have left; month the same;
        4/minute per key only when every key is a public one."""
        from stealthops import budget
        known = [a for a in accounts if isinstance(a.get("daily_allowed"), int)]
        if not known or len(known) < len(accounts):
            return  # a key we couldn't read: keep the configured limits
        used = budget.usage("virustotal")

        def limit(window: str, allowed_key: str, used_key: str) -> int:
            # Calls the keys have left = allowed - max(what VT counted, what this machine sent):
            # the account figure is cached up to VT_QUOTA_TTL, so calls since the read are missing
            # from it.  The ledger can't be split per key: with several keys this errs on "less left".
            local = used.get(window, 0)
            allowed = sum(a[allowed_key] for a in known)
            account = sum(a.get(used_key) or 0 for a in known)
            return local + max(0, allowed - max(account, local))
        limits = {"day": limit("day", "daily_allowed", "daily_used")}
        if all(isinstance(a.get("monthly_allowed"), int) and isinstance(a.get("monthly_used"), int) for a in known):
            limits["month"] = limit("month", "monthly_allowed", "monthly_used")
        if all(a.get("public") for a in known):
            limits["minute"] = virustotal.PUBLIC_MINUTE * len(known)
        budget.set_runtime_limits("virustotal", limits)

    def _budget_gate(self, provider: str) -> dict[str, Any] | None:
        """None when the lookup may run, else the budget-exhausted payload."""
        from stealthops import budget
        if not self.enforce_budgets or not budget.enforcement_enabled() or not budget.limits_for(provider):
            return None
        budget.wait_for_minute(provider)
        verdict = budget.check(provider)
        return None if verdict.allowed else budget.exhausted_payload(provider, verdict)

    def run_cached(self, target: str, raw_selection: str, passive_only: bool = False, fresh: bool = False,
                   exclude_opt_in: bool = False) -> dict[str, Any]:
        """run() with the per-provider result cache (scope = provider name, the scope the web
        UI, bulk and MCP use).  Only successful payloads are cached, so a budget or rate-limit
        error never sticks.  Cached payloads carry `_cached_at` (epoch seconds)."""
        from stealthops import cache
        resolved = self.resolve_requested(raw_selection)
        if exclude_opt_in:
            resolved = [p for p in resolved if not PROVIDER_SPECS[p].opt_in]
        target_type, _ = classify_target(target)
        cached: dict[str, dict[str, Any]] = {}
        to_run: list[str] = []
        for provider in resolved:
            scope = f"{provider}:passive" if passive_only and provider == "viewdns" else provider
            hit = None
            if not fresh and self._provider_supports_target(provider, target_type):
                hit = cache.get(target, scope) or (cache.get(target, provider) if scope != provider else None)
            if hit and not hit[0].get("error"):
                cached[provider] = {**hit[0], "_cached_at": hit[1]}
            else:
                to_run.append(provider)
        if to_run:
            out = self.run(target, ",".join(to_run), passive_only=passive_only)
            for provider, payload in (out.get("providers") or {}).items():
                # "transient": a free provider's partial answer (e.g. Wayback CDX
                # timeout) — not cached so the next query retries instead of
                # serving the gap for the whole TTL.
                if isinstance(payload, dict) and not payload.get("error") and not payload.get("transient"):
                    scope = f"{provider}:passive" if passive_only and provider == "viewdns" else provider
                    cache.put(target, scope, payload)
        else:
            out = {"enabled": bool(resolved), "target_type": target_type, "providers": {}, "skipped": []}
            if passive_only:
                out["passive_only"] = True
        out["selection"] = parse_enrichment_selection(raw_selection)
        out["resolved"] = resolved
        out["providers"] = {**cached, **(out.get("providers") or {})}
        return out

    def _record_usage(self, provider: str, error: bool, calls: Any = 1) -> None:
        # Shared, persistent ledger (all processes/modes).  Providers that send several HTTP
        # queries per lookup (DNSDB) report `calls_made`: quotas count queries, not lookups.
        try:
            from stealthops import budget
            if calls != 0:   # 0 = nothing was sent (a key skipped for a used-up quota)
                budget.record(provider, calls if isinstance(calls, int) and calls > 0 else 1)
        except Exception:
            pass
        with self._usage_lock:
            if provider not in self._usage:
                return
            self._usage[provider]["attempts"] += 1
            if error:
                self._usage[provider]["errors"] += 1
            else:
                self._usage[provider]["success"] += 1

    def _run_provider(self, provider: str, target: str, key: str,
                      options: dict[str, Any] | None = None) -> dict[str, Any]:
        adapter = _PROVIDER_ADAPTERS.get(provider)
        if not adapter:
            return {"error": "adapter_not_implemented"}
        semaphore = _PROVIDER_SEMAPHORES.get(provider)
        opts = options or {}
        for attempt in range(len(RATE_LIMIT_RETRY_DELAYS) + 1):
            if semaphore:
                with semaphore:
                    payload = adapter.run(target, key, **opts)
            else:
                payload = adapter.run(target, key, **opts)
            error = str(payload.get("error") or "").lower() if isinstance(payload, dict) else ""
            if not (error and any(m in error for m in _TRANSIENT_429_MARKERS) and "429" in error):
                return payload
            if is_quota_error(error):   # a used-up daily / monthly allowance: waiting seconds changes nothing
                break
            if attempt < len(RATE_LIMIT_RETRY_DELAYS):
                time.sleep(RATE_LIMIT_RETRY_DELAYS[attempt])
        if isinstance(payload, dict):
            payload["rate_limited"] = True
        return payload

    @staticmethod
    def _should_retry_with_next_key(error_text: str) -> bool:
        text = str(error_text or "").strip().lower()
        if not text:
            return False
        retry_markers = (
            "http 401", "http 403", "http 429", "unauthorized", "forbidden",
            "invalid api", "invalid key", "bad api key", "rate limit",
            "quota", "credits", "key exhausted", "account limit",
        )
        return any(marker in text for marker in retry_markers)

    def run_one(self, target: str, provider: str, passive_only: bool = False,
                options: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run a single named provider and return its payload dict (keys redacted).
        options: extra keyword arguments for the adapter's run() (e.g. DNSDB scope/limit/rrtypes)."""
        if passive_only and not self.passive_allowed(provider):
            return {"error": "not_passive: provider queries target-controlled nameservers"}
        token = _PASSIVE_ONLY.set(bool(passive_only))
        try:
            return self._run_one(target, provider, options or {})
        finally:
            _PASSIVE_ONLY.reset(token)

    def _run_one(self, target: str, provider: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
        keys = self._keys.get(provider, [])
        target_type, _ = classify_target(target)
        if not provider_available_in_mode(provider):
            return {"error": "provider_disabled_in_hosted_mode"}
        if not self._provider_supports_target(provider, target_type):
            return {"error": f"unsupported_target_type:{target_type}"}
        if self._provider_requires_key(provider) and not keys:
            return {"error": "missing_api_key"}
        keys = self.ordered_keys(provider)
        blocked = self._budget_gate(provider)
        if blocked:
            return blocked
        try:
            payload = self._run_provider_with_fallback(provider, target, keys, options or {})
            payload = self._redacted(self._with_summary(provider, payload))
            self._record_usage(provider, error=bool(payload.get("error")), calls=payload.get("calls_made", 1))
            return payload
        except Exception as exc:
            self._record_usage(provider, error=True)
            return self._error_payload(exc)

    # ------------------------------------------------------------ used-up quotas
    # A provider that answered "quota used up" for a key is not asked with that key again until the
    # quota can have reset (next UTC midnight, or the 1st of next month when it said "month"):
    # before, every lookup re-sent the call (and retried it).  Kept in the cache DB so every process
    # (console, web, MCP) knows; keyed by a hash of the key, so a new key is tried at once.
    QUOTA_BLOCK_SCOPE = "quota_block"

    @staticmethod
    def _quota_block_key(provider: str, key: str) -> str:
        import hashlib
        return f"{provider}:{hashlib.sha256(key.encode()).hexdigest()[:16]}"

    def _quota_blocked(self, provider: str, key: str) -> dict[str, Any] | None:
        try:
            from stealthops import cache
            hit = cache.get(self._quota_block_key(provider, key), self.QUOTA_BLOCK_SCOPE, ttl=32 * 86400)
        except Exception:
            return None
        if hit and float(hit[0].get("until") or 0) > time.time():
            return hit[0]
        return None

    def _note_quota(self, provider: str, key: str, error_text: str) -> None:
        if not (("http 429" in error_text or "http 402" in error_text) and is_quota_error(error_text)):
            return
        import datetime as _dt
        now = _dt.datetime.now(_dt.timezone.utc)
        if "month" in error_text.lower():
            until = (now.replace(day=28) + _dt.timedelta(days=4)).replace(day=1, hour=0, minute=0, second=0,
                                                                         microsecond=0)
        else:
            until = (now + _dt.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        try:
            from stealthops import cache
            cache.put(self._quota_block_key(provider, key), self.QUOTA_BLOCK_SCOPE,
                      {"until": until.timestamp(), "until_text": until.strftime("%Y-%m-%d %H:%M UTC"),
                       "seen": now.strftime("%Y-%m-%d %H:%M UTC"), "error": error_text[:200]})
        except Exception:
            pass

    def _run_provider_with_fallback(self, provider: str, target: str, keys: list[str],
                                    options: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self._provider_requires_key(provider):
            return self._run_provider(provider, target, "", options)

        candidates = keys or [""]
        blocked = {k: b for k in candidates if k and (b := self._quota_blocked(provider, k))}
        if blocked and len(blocked) == len(candidates):
            b = next(iter(blocked.values()))
            many = len(blocked) > 1
            return {"error": f"quota_used_up: {'every key' if many else 'the key'} answered 'quota used up' "
                             f"({b.get('seen')}); not asked again until {b.get('until_text')}. "
                             "Add another key with set-key to use it now",
                    "quota_blocked_until": b.get("until_text"), "transient": True, "calls_made": 0}
        candidates = [k for k in candidates if k not in blocked]
        errors: list[str] = []
        calls = 0
        for index, key in enumerate(candidates):
            payload = self._run_provider(provider, target, key, options)
            if isinstance(payload, dict) and isinstance(payload.get("calls_made"), int):
                calls += payload["calls_made"]
                payload["calls_made"] = calls  # queries sent with every key tried
            error_text = str(payload.get("error") or "").strip()
            if not error_text:
                if index > 0:
                    payload["key_fallback_used"] = True
                    payload["key_attempts"] = index + 1
                return payload
            errors.append(error_text)
            if key:
                self._note_quota(provider, key, error_text)
            if index >= len(candidates) - 1 or not self._should_retry_with_next_key(error_text):
                if index > 0:
                    payload["key_fallback_used"] = True
                    payload["key_attempts"] = index + 1
                    payload["key_errors"] = errors
                return payload

        return {"error": errors[-1] if errors else "missing_api_key"}
