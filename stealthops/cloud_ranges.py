"""Which cloud / CDN an IP belongs to, from the providers' own published range lists.

Zero project imports (keystore is imported lazily for the storage folder).  Sources (keyless,
public, fetched direct: they reveal nothing about a target):
  AWS           ip-ranges.amazonaws.com/ip-ranges.json      prefix -> region + service (EC2, CLOUDFRONT, ...)
  Google Cloud  www.gstatic.com/ipranges/cloud.json         prefix -> region (scope)
  Oracle Cloud  docs.oracle.com/.../public_ip_ranges.json   prefix -> region + tags (OCI, OSN, OBJECT_STORAGE)
  Cloudflare    www.cloudflare.com/ips-v4, ips-v6           prefix (CDN)
  Fastly        api.fastly.com/public-ip-list               prefix (CDN)
Azure publishes its Service Tags only through a download page whose file name changes weekly:
not included.

The parsed lists are stored in `<keys dir>/feeds/cloud_ranges.json` (STEALTHOPS_CLOUD_RANGES
overrides the path) and refreshed in the background when older than a day, so a lookup is a
local longest-prefix match.  Only the very first use on a machine waits for the download
(`describe(..., wait=)`).  A source that fails keeps its previous entries.
"""
from __future__ import annotations

import ipaddress
import sys
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import requests


def _replace_atomically(path: Path, data: str | bytes) -> None:
    """Write through a temp file unique to this process and thread, then os.replace: two
    concurrent refreshes (two processes, or a thread and a warm-up) never share a temp file."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        if isinstance(data, bytes):
            tmp.write_bytes(data)
        else:
            tmp.write_text(data, encoding="utf-8")
        tmp.replace(path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise

REFRESH_SECONDS = 86400
FETCH_TIMEOUT = (6, 30)

AWS_SERVICE_LABELS = {
    "AMAZON": "Amazon (general)", "EC2": "EC2", "CLOUDFRONT": "CloudFront",
    "CLOUDFRONT_ORIGIN_FACING": "CloudFront origin-facing", "S3": "S3", "API_GATEWAY": "API Gateway",
    "GLOBALACCELERATOR": "Global Accelerator", "ROUTE53": "Route 53", "ROUTE53_HEALTHCHECKS":
    "Route 53 health checks", "ROUTE53_HEALTHCHECKS_PUBLISHING": "Route 53 health checks",
    "ROUTE53_RESOLVER": "Route 53 Resolver", "DYNAMODB": "DynamoDB", "EC2_INSTANCE_CONNECT":
    "EC2 Instance Connect", "WORKSPACES_GATEWAYS": "WorkSpaces gateways", "CHIME_VOICECONNECTOR":
    "Chime Voice Connector", "CHIME_MEETINGS": "Chime meetings", "AMAZON_CONNECT": "Amazon Connect",
    "KINESIS_VIDEO_STREAMS": "Kinesis Video Streams", "CODEBUILD": "CodeBuild", "CLOUD9": "Cloud9",
    "AMAZON_APPFLOW": "AppFlow", "MEDIA_PACKAGE_V2": "MediaPackage", "IVS_REALTIME": "IVS real-time",
    "IVS_LOW_LATENCY": "IVS low-latency", "EBS": "EBS",
}
PROVIDER_LABELS = {"aws": "AWS", "gcp": "Google Cloud", "oracle": "Oracle Cloud", "azure": "Azure",
                   "cloudflare": "Cloudflare", "fastly": "Fastly",
                   "asn": "cloud AS prefixes (RIPEstat)"}
CDN_SERVICES = {("aws", "CLOUDFRONT")}
CDN_PROVIDERS = {"cloudflare", "fastly"}


# ---------------------------------------------------------------------------
# Source parsers: text/JSON -> [(cidr, region, service), ...]
# ---------------------------------------------------------------------------

def _parse_aws(data: Any) -> list[tuple[str, str, str]]:
    out = []
    for row in (data or {}).get("prefixes") or []:
        if isinstance(row, dict) and row.get("ip_prefix"):
            out.append((str(row["ip_prefix"]), str(row.get("region") or ""), str(row.get("service") or "")))
    for row in (data or {}).get("ipv6_prefixes") or []:
        if isinstance(row, dict) and row.get("ipv6_prefix"):
            out.append((str(row["ipv6_prefix"]), str(row.get("region") or ""), str(row.get("service") or "")))
    return out


def _parse_gcp(data: Any) -> list[tuple[str, str, str]]:
    out = []
    for row in (data or {}).get("prefixes") or []:
        if not isinstance(row, dict):
            continue
        cidr = row.get("ipv4Prefix") or row.get("ipv6Prefix")
        if cidr:
            out.append((str(cidr), str(row.get("scope") or ""), str(row.get("service") or "Google Cloud")))
    return out


def _parse_oracle(data: Any) -> list[tuple[str, str, str]]:
    out = []
    for region in (data or {}).get("regions") or []:
        if not isinstance(region, dict):
            continue
        name = str(region.get("region") or "")
        for row in region.get("cidrs") or []:
            if isinstance(row, dict) and row.get("cidr"):
                out.append((str(row["cidr"]), name, ",".join(str(t) for t in row.get("tags") or [])))
    return out


def _parse_lines(text: str) -> list[tuple[str, str, str]]:
    return [(line.strip(), "", "") for line in str(text or "").splitlines()
            if line.strip() and not line.startswith("#")]


def _parse_fastly(data: Any) -> list[tuple[str, str, str]]:
    rows = list((data or {}).get("addresses") or []) + list((data or {}).get("ipv6_addresses") or [])
    return [(str(c), "", "") for c in rows if c]


def _get_json(url: str) -> Any:
    resp = requests.get(url, timeout=FETCH_TIMEOUT)
    resp.raise_for_status()
    return resp.json()


def _get_text(url: str) -> str:
    resp = requests.get(url, timeout=FETCH_TIMEOUT)
    resp.raise_for_status()
    return resp.text


def _fetch_aws():
    return _parse_aws(_get_json("https://ip-ranges.amazonaws.com/ip-ranges.json"))


def _fetch_gcp():
    return _parse_gcp(_get_json("https://www.gstatic.com/ipranges/cloud.json"))


def _fetch_oracle():
    return _parse_oracle(_get_json("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"))


def _fetch_cloudflare():
    return (_parse_lines(_get_text("https://www.cloudflare.com/ips-v4"))
            + _parse_lines(_get_text("https://www.cloudflare.com/ips-v6")))


def _fetch_fastly():
    return _parse_fastly(_get_json("https://api.fastly.com/public-ip-list"))


# Azure publishes its ranges as a weekly "Service Tags" file whose name carries the publication date
# (ServiceTags_Public_YYYYMMDD.json, a Monday so far) in a fixed folder; the download page that links
# it refuses scripts.  Older files stay up, so the newest is found by checking back week by week.
AZURE_URL = ("https://download.microsoft.com/download/7/1/D/71D86715-5596-4529-9B13-DA13A5DE5B63/"
             "ServiceTags_Public_{date}.json")
AZURE_WEEKS_BACK = 9
AZURE_CDN_TAGS = {"AzureFrontDoor.Frontend", "AzureFrontDoor.FirstParty"}


def _azure_candidates(today: Any = None) -> list[str]:
    """Dates to try, newest first: the last AZURE_WEEKS_BACK Mondays, then the other days of the
    last three weeks (in case Microsoft moves publication to another weekday)."""
    import datetime
    day = today or datetime.datetime.now(datetime.timezone.utc).date()
    monday = day - datetime.timedelta(days=day.weekday())
    dates = [monday - datetime.timedelta(weeks=i) for i in range(AZURE_WEEKS_BACK)]
    others = [day - datetime.timedelta(days=i) for i in range(21)]
    out = [d.strftime("%Y%m%d") for d in dates]
    out += [d.strftime("%Y%m%d") for d in others if d.strftime("%Y%m%d") not in out]
    return out


def _azure_newest_url() -> str:
    for date in _azure_candidates():
        url = AZURE_URL.format(date=date)
        try:
            if requests.head(url, timeout=FETCH_TIMEOUT, allow_redirects=True).status_code == 200:
                return url
        except requests.RequestException:
            continue
    raise ValueError(f"no Azure Service Tags file found in the last {AZURE_WEEKS_BACK} weeks")


def _parse_azure(data: Any) -> list[tuple[str, str, str]]:
    """Service tag -> (prefix, region, tag).  Regional tags are 'Name.Region'; the tag name keeps the
    service (AzureCloud = any Azure address, dropped when a specific service shares the prefix)."""
    out = []
    for tag in (data or {}).get("values") or []:
        if not isinstance(tag, dict):
            continue
        name = str(tag.get("name") or "")
        props = tag.get("properties") if isinstance(tag.get("properties"), dict) else {}
        region = str(props.get("region") or "")
        service = name
        if region and "." in name and name.rsplit(".", 1)[1].lower() == region.lower():
            service = name.rsplit(".", 1)[0]
        for cidr in props.get("addressPrefixes") or []:
            out.append((str(cidr), region, service))
    return out


def _fetch_azure():
    return _parse_azure(_get_json(_azure_newest_url()))


# Clouds without a published list: attribution by origin AS (resources/cloud_asns.csv), prefixes
# from RIPEstat announced-prefixes.  Kept in a separate index that answers only when no published
# list matches, and marked basis "asn" (the AS may announce space it leases to others).
RIPESTAT_PREFIXES = "https://stat.ripe.net/data/announced-prefixes/data.json"
ASN_FETCH_WORKERS = 6


def _resource(name: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", "")) / "resources" if getattr(sys, "_MEIPASS", None) else \
        Path(__file__).parent / "resources"
    return base / name


def cloud_asns() -> dict[int, dict[str, str]]:
    """{asn: {provider, kind}} from the bundled table."""
    out: dict[int, dict[str, str]] = {}
    try:
        text = _resource("cloud_asns.csv").read_text(encoding="utf-8")
    except OSError:
        return out
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3 and parts[0].isdigit():
            out[int(parts[0])] = {"provider": parts[1], "kind": parts[2]}
    return out


def _asn_prefixes(asn: int) -> list[tuple[str, str, str]]:
    data = _get_json(f"{RIPESTAT_PREFIXES}?resource=AS{asn}&sourceapp=stealthops")
    rows = ((data or {}).get("data") or {}).get("prefixes") or []
    return [(str(r["prefix"]), "", f"AS{asn}") for r in rows if isinstance(r, dict) and r.get("prefix")]


def _fetch_asn():
    from concurrent.futures import ThreadPoolExecutor
    table = cloud_asns()
    out: list[tuple[str, str, str]] = []
    failed = 0
    with ThreadPoolExecutor(max_workers=ASN_FETCH_WORKERS) as pool:
        for rows in pool.map(lambda a: _safe_prefixes(a), sorted(table)):
            if rows is None:
                failed += 1
            else:
                out.extend(rows)
    if table and failed > len(table) // 2:
        raise ValueError(f"RIPEstat announced-prefixes failed for {failed} of {len(table)} networks")
    return out


def _safe_prefixes(asn: int) -> list[tuple[str, str, str]] | None:
    try:
        return _asn_prefixes(asn)
    except Exception:
        return None


SOURCES = {"aws": _fetch_aws, "gcp": _fetch_gcp, "oracle": _fetch_oracle, "azure": _fetch_azure,
           "cloudflare": _fetch_cloudflare, "fastly": _fetch_fastly, "asn": _fetch_asn}
ASN_SOURCE = "asn"


# ---------------------------------------------------------------------------
# Index
# ---------------------------------------------------------------------------

class _Index:
    """Longest-prefix match: {version: {prefixlen: {network_int: entry}}}."""

    def __init__(self, sources: dict[str, dict[str, Any]]):
        self.tables: dict[int, dict[int, dict[int, dict[str, Any]]]] = {4: {}, 6: {}}
        self.count = 0
        for provider, src in sources.items():
            for cidr, region, service in src.get("entries") or []:
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                table = self.tables[net.version].setdefault(net.prefixlen, {})
                key = int(net.network_address)
                entry = table.get(key)
                if entry is None or entry["provider"] != provider:
                    entry = {"provider": provider, "prefix": str(net), "region": region, "services": []}
                    table[key] = entry
                    self.count += 1
                if service and service not in entry["services"]:
                    entry["services"].append(service)
                if region and not entry["region"]:
                    entry["region"] = region
        self.lengths = {v: sorted(t, reverse=True) for v, t in self.tables.items()}

    def match(self, ip: str) -> dict[str, Any] | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        bits = 32 if addr.version == 4 else 128
        value = int(addr)
        table = self.tables[addr.version]
        for length in self.lengths[addr.version]:
            mask = ((1 << length) - 1) << (bits - length) if length else 0
            entry = table[length].get(value & mask)
            if entry:
                return entry
        return None


_lock = threading.Lock()
_state: dict[str, Any] = {"index": None, "sources": {}, "loaded_from": None}
_thread: threading.Thread | None = None
_last_start = 0.0
_generation = 0          # bumped by reset(): a refresh started before it must not install
_done = threading.Event()
RETRY_SECONDS = 600


def _path() -> Path:
    override = os.environ.get("STEALTHOPS_CLOUD_RANGES")
    if override:
        return Path(override)
    from stealthops.keystore import _keys_dir
    return _keys_dir() / "feeds" / "cloud_ranges.json"


def _install(sources: dict[str, dict[str, Any]], origin: str, gen: int | None = None) -> None:
    index = _Index({k: v for k, v in sources.items() if k != ASN_SOURCE})
    asn_index = _Index({k: v for k, v in sources.items() if k == ASN_SOURCE})
    with _lock:
        if gen is not None and gen != _generation:
            return
        _state.update(index=index, asn_index=asn_index, sources=sources, loaded_from=origin)


def load_entries(entries: dict[str, list[tuple[str, str, str]]], fetched_at: float | None = None) -> None:
    """Install ranges directly ({provider: [(cidr, region, service), ...]}): tests and tools."""
    now = fetched_at if fetched_at is not None else time.time()
    _install({p: {"fetched_at": now, "entries": [tuple(e) for e in rows]} for p, rows in entries.items()},
             "memory")
    _done.set()


def reset() -> None:
    global _thread, _last_start, _generation
    with _lock:
        _generation += 1
        _state.update(index=None, asn_index=None, sources={}, loaded_from=None)
    _thread = None
    _last_start = 0.0
    _done.clear()


def _stale(sources: dict[str, dict[str, Any]]) -> bool:
    now = time.time()
    return any(name not in sources or now - float(sources[name].get("fetched_at") or 0) > REFRESH_SECONDS
               for name in SOURCES)


def refresh(force: bool = False, gen: int | None = None) -> dict[str, Any]:
    """Download stale sources (all with force), store, install.  Returns {source: error|None}."""
    with _lock:
        sources = {k: dict(v) for k, v in (_state.get("sources") or {}).items()}
    now = time.time()
    report: dict[str, Any] = {}
    for name, fetch in SOURCES.items():
        old = sources.get(name) or {}
        if not force and old and now - float(old.get("fetched_at") or 0) <= REFRESH_SECONDS:
            continue
        try:
            rows = fetch()
            if not rows:
                raise ValueError("empty list")
            sources[name] = {"fetched_at": now, "entries": [list(r) for r in rows]}
            report[name] = None
        except Exception as exc:  # keep the previous entries
            msg = (str(exc).splitlines() or [exc.__class__.__name__])[0][:160]
            sources[name] = dict(old, error=msg, tried_at=now) if old else {"fetched_at": 0, "entries": [],
                                                                          "error": msg, "tried_at": now}
            report[name] = msg
    if report:
        try:
            path = _path()
            path.parent.mkdir(parents=True, exist_ok=True)
            _replace_atomically(path, json.dumps({"sources": sources}))
        except OSError:
            pass
    _install(sources, "download", gen)
    return report


def _load_disk(gen: int | None = None) -> bool:
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    sources = data.get("sources") if isinstance(data, dict) else None
    if not isinstance(sources, dict) or not sources:
        return False
    _install(sources, "disk", gen)
    return True


def _worker(gen: int) -> None:
    try:
        if _state.get("index") is None:
            _load_disk(gen)
            if _state.get("index") is not None:
                _done.set()  # usable now, even if a refresh follows
        if gen == _generation and _stale(_state.get("sources") or {}):
            refresh(gen=gen)
    except Exception:
        pass
    finally:
        _done.set()


def ensure_loading() -> None:
    """Start loading (disk, then download if stale) in the background; never blocks.
    At most one attempt per RETRY_SECONDS, so an offline machine doesn't retry on every lookup."""
    global _thread, _last_start
    with _lock:
        if _state.get("loaded_from") == "memory":
            return
        if _thread is not None and _thread.is_alive():
            return
        if _state.get("index") is not None and not _stale(_state.get("sources") or {}):
            return
        if _last_start and time.time() - _last_start < RETRY_SECONDS:
            return
        _last_start = time.time()
        _thread = threading.Thread(target=_worker, args=(_generation,), name="cloud-ranges", daemon=True)
        _thread.start()


def lookup(ip: str, wait: float = 0.0) -> dict[str, Any] | None:
    """The cloud/CDN range holding this IP, or None.  wait: seconds to wait for a first load."""
    ensure_loading()
    if _state.get("index") is None and wait > 0:
        _done.wait(wait)
    index = _state.get("index")
    entry = index.match(ip) if index is not None else None
    if entry is None:   # no published list: the AS-number fallback
        asn_index = _state.get("asn_index")
        entry = asn_index.match(ip) if asn_index is not None else None
    return _describe_entry(ip, entry) if entry else None


ASN_NOTE = ("attributed by origin AS (no published range list): the AS may announce space it leases to other "
            "companies; RIPEstat's possible_leased_space (lookup with provider ripestat) checks that")


PLATFORM_NOTE = ("shared website platform: thousands of unrelated sites share these addresses, so names co-hosted "
                 "on the IP are not related; the platform is the recipient for a records request")


def _describe_asn_entry(ip: str, entry: dict[str, Any]) -> dict[str, Any]:
    table = cloud_asns()
    asns = [int(s[2:]) for s in entry.get("services") or [] if s.startswith("AS") and s[2:].isdigit()]
    info = next((table[a] for a in asns if a in table), {})
    out: dict[str, Any] = {"ip": ip, "provider": info.get("provider") or (f"AS{asns[0]}" if asns else "unknown"),
                           "prefix": entry["prefix"], "basis": "asn", "asn": asns[0] if asns else None,
                           "kind": info.get("kind"), "note": ASN_NOTE}
    if info.get("kind") == "cdn":
        out["cdn"] = True
    elif info.get("kind") == "platform":
        out["shared_platform"] = True
        out["platform_note"] = PLATFORM_NOTE
    return {k: v for k, v in out.items() if v not in (None, "")}


def _describe_entry(ip: str, entry: dict[str, Any]) -> dict[str, Any]:
    provider = entry["provider"]
    if provider == ASN_SOURCE:
        return _describe_asn_entry(ip, entry)
    services = list(entry.get("services") or [])
    if provider == "aws" and len(services) > 1 and "AMAZON" in services:
        services.remove("AMAZON")  # the general block also lists the specific service
    if provider == "aws":
        labels = [AWS_SERVICE_LABELS.get(s, s.replace("_", " ").title()) for s in services]
    elif provider == "oracle":
        labels = [t for s in services for t in s.split(",") if t]
    elif provider == "azure":
        specific = [s for s in services if s != "AzureCloud"]
        labels = specific or []
    else:
        labels = [s for s in services if s and s != "Google Cloud"]
    out: dict[str, Any] = {"ip": ip, "provider": PROVIDER_LABELS.get(provider, provider), "prefix": entry["prefix"],
                           "basis": "published list"}
    if labels:
        out["service"] = ", ".join(labels)
    if entry.get("region") and entry["region"] not in ("GLOBAL", "global"):
        out["region"] = entry["region"]
    if (provider in CDN_PROVIDERS or any((provider, s) in CDN_SERVICES for s in services)
            or (provider == "azure" and any(s in AZURE_CDN_TAGS for s in services))):
        out["cdn"] = True
    return out


def status() -> str:
    if _state.get("index") is not None:
        return "ready"
    if _thread is not None and _thread.is_alive():
        return "loading"
    return "unavailable"


def describe(ips: list[str], wait: float = 5.0) -> dict[str, Any]:
    """Core-result section: {status, matches, unmatched, checked, sources}."""
    seen = []
    for ip in ips or []:
        text = str(ip).strip()
        if text and text not in seen:
            try:
                addr = ipaddress.ip_address(text)
            except ValueError:
                continue
            if addr.is_global:
                seen.append(text)
    out: dict[str, Any] = {"checked": len(seen), "matches": [], "unmatched": []}
    if not seen:
        out["status"] = status()
        return out
    for ip in seen:
        hit = lookup(ip, wait=wait)
        (out["matches"].append(hit) if hit else out["unmatched"].append(ip))
    out["status"] = status()
    with _lock:
        sources = dict(_state.get("sources") or {})
    failed = sorted(name for name, src in sources.items() if src.get("error") and not src.get("entries"))
    if failed:
        out["sources_unavailable"] = [PROVIDER_LABELS.get(n, n) for n in failed]
    return out


def match_label(hit: dict[str, Any]) -> str:
    bits = [hit.get("provider") or "", hit.get("service") or "", hit.get("region") or ""]
    text = " ".join(b for b in bits if b)
    via = f", AS{hit['asn']}" if hit.get("basis") == "asn" and hit.get("asn") else ""
    geo = " [GeoLite]" if hit.get("region_basis") == "geolite" else ""
    return (f"{text}{geo} ({hit.get('prefix')}{via})" + (" [CDN]" if hit.get("cdn") else "")
            + (" [shared platform]" if hit.get("shared_platform") else "")
            + (" [by AS number]" if hit.get("basis") == "asn" else ""))


def format_lines(section: dict[str, Any]) -> list[str]:
    groups: dict[str, list[str]] = {}
    for m in section.get("matches") or []:
        groups.setdefault(match_label(m), []).append(str(m["ip"]))
    lines = []
    for label, ips in groups.items():
        shown = ", ".join(ips[:4]) + (f" (+{len(ips) - 4} more)" if len(ips) > 4 else "")
        lines.append(f"- {shown}: {label}")
    if section.get("unmatched"):
        shown = ", ".join(section["unmatched"][:5]) + (" ..." if len(section["unmatched"]) > 5 else "")
        lines.append(f"- not in AWS / Azure / Google Cloud / Oracle / Cloudflare / Fastly ranges or a known "
                     f"cloud AS: {shown}")
    if any(m.get("basis") == "asn" for m in section.get("matches") or []):
        lines.append("  [by AS number]: the AS may announce space it leases to others (weaker than a published list)")
    if any(m.get("shared_platform") for m in section.get("matches") or []):
        lines.append("  [shared platform]: many unrelated sites share these addresses; co-hosted names are not related")
    if section.get("status") == "loading" and not section.get("matches"):
        lines.append("  (cloud range lists still downloading: try again in a moment)")
    if section.get("sources_unavailable"):
        lines.append(f"  (lists unavailable: {', '.join(section['sources_unavailable'])})")
    return lines
