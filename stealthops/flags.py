"""Provider verdicts as flags: what a provider itself says about an indicator, in its own terms.

StealthOps does not rate indicators.  Evidence that cannot carry a verdict on its own (sandbox samples
that contacted a name, open ports, service counts, pulse counts, urlscan hits, passive DNS) is shown as
evidence in each provider's section, never turned into a risk level.  A flag is only ever a statement a
provider made: VirusTotal engines detecting it, AbuseIPDB's confidence score, GreyNoise's
classification, a blocklist or IOC feed listing it.

`provider_flags(provider, payload)` -> [{provider, text, tone, date?}], tone "bad" (listed or detected),
"warn" (weaker provider statement) or "good" (the provider says it is known benign).  Tones only colour
the line; nothing adds them up.  `collect(providers)` gathers them for every provider in an enrichment
result.  Zero project imports.
"""
from __future__ import annotations

from typing import Any, Callable

Flag = dict[str, Any]
TONE_ORDER = {"bad": 0, "warn": 1, "good": 2}


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _date(value: Any) -> str | None:
    text = str(value or "").strip()
    return text[:10] if len(text) >= 10 and text[4:5] == "-" else None


def _flag(provider: str, text: str, tone: str | None, date: Any = None) -> Flag:
    out: Flag = {"provider": provider, "text": text, "tone": tone}
    if _date(date):
        out["date"] = _date(date)
    return out


def _virustotal(p: dict) -> list[Flag]:
    stats = p.get("last_analysis_stats") if isinstance(p.get("last_analysis_stats"), dict) else {}
    mal, susp = _int(stats.get("malicious")), _int(stats.get("suspicious"))
    total = sum(_int(v) for v in stats.values())
    out = []
    if mal or susp:
        bits = [f"{mal} malicious"] if mal else []
        bits += [f"{susp} suspicious"] if susp else []
        out.append(_flag("virustotal", f"{' and '.join(bits)} of {total} engines", "bad" if mal else "warn",
                         p.get("last_analysis")))
    if _int(p.get("reputation")) < 0:
        out.append(_flag("virustotal", f"community reputation {p['reputation']}", "warn"))
    return out


def _abuseipdb(p: dict) -> list[Flag]:
    score = _int(p.get("abuse_confidence_score"))
    out = []
    if score or _int(p.get("total_reports")):
        reports = _int(p.get("total_reports"))
        text = f"abuse confidence {score}%" + (f" ({reports} report{'s' if reports != 1 else ''})" if reports else "")
        out.append(_flag("abuseipdb", text, "bad" if score >= 75 else "warn", p.get("last_reported_at")))
    if p.get("is_whitelisted"):
        out.append(_flag("abuseipdb", "on AbuseIPDB's allow list", "good"))
    return out


def _greynoise(p: dict) -> list[Flag]:
    if str(p.get("target_type")) == "asn":
        mal = 0
        for c in p.get("classifications") or []:
            if isinstance(c, dict) and str(c.get("value") or c.get("name") or "").strip().lower() == "malicious":
                mal += _int(c.get("count"))
        return [_flag("greynoise", f"{mal} IPs in this network classified malicious", "warn")] if mal else []
    cls = str(p.get("classification") or "").lower()
    name = f": {p['name']}" if p.get("name") and str(p.get("name")).lower() != "unknown" else ""
    if cls == "malicious":
        return [_flag("greynoise", f"classified malicious{name}", "bad", p.get("last_seen"))]
    if cls == "suspicious":
        return [_flag("greynoise", f"classified suspicious{name}", "warn", p.get("last_seen"))]
    if cls == "benign" or p.get("riot"):
        return [_flag("greynoise", ("common business service" if p.get("riot") else "known benign scanner") + name,
                      "good")]
    return []


def _spamhaus(p: dict) -> list[Flag]:
    if not p.get("listed"):
        return []
    ids = [str(m.get("sblid")) for m in p.get("drop_matches") or [] if isinstance(m, dict) and m.get("sblid")]
    return [_flag("spamhaus", f"listed on {p.get('list') or 'DROP'}" + (f" ({', '.join(ids[:3])})" if ids else ""),
                  "bad")]


def _abusech(p: dict) -> list[Flag]:
    out = []
    iocs = [i for i in p.get("threatfox_iocs") or [] if isinstance(i, dict)]
    if iocs:
        families = sorted({str(i["malware"]) for i in iocs if i.get("malware")})
        newest = max((str(i.get("first_seen") or "") for i in iocs), default="")
        out.append(_flag("abusech", f"ThreatFox: {len(iocs)} IOC{'s' if len(iocs) != 1 else ''}"
                         + (f" ({', '.join(families[:3])})" if families else ""), "bad", newest))
    urls = [u for u in p.get("urlhaus_urls") or [] if isinstance(u, dict)]
    if urls:
        online = _int(p.get("urlhaus_online_urls"))
        out.append(_flag("abusech", f"URLhaus: {len(urls)} malware URL{'s' if len(urls) != 1 else ''}"
                         + (f", {online} online" if online else ""), "bad",
                         max((str(u.get("added") or "") for u in urls), default="")))
    single = p.get("urlhaus_url") if isinstance(p.get("urlhaus_url"), dict) else {}
    if single:
        out.append(_flag("abusech", f"URLhaus: listed as a malware URL ({single.get('status') or 'status unknown'})",
                         "bad", single.get("added")))
    feodo = p.get("feodo") if isinstance(p.get("feodo"), dict) else {}
    if p.get("feodo_listed"):
        out.append(_flag("abusech", "Feodo Tracker: botnet C2" + (f" ({feodo['malware']})" if feodo.get("malware") else ""),
                         "bad", feodo.get("last_online") or feodo.get("first_seen")))
    return out


def _mxtoolbox(p: dict) -> list[Flag]:
    listed = ((p.get("blocklists") or {}).get("listed") if isinstance(p.get("blocklists"), dict) else None) or []
    names = sorted({str(i.get("name")) for i in listed if isinstance(i, dict) and i.get("name")})
    if not names:
        return []
    return [_flag("mxtoolbox", f"on {len(names)} blocklist{'s' if len(names) != 1 else ''}: {', '.join(names[:4])}"
                  + (" ..." if len(names) > 4 else ""), "bad")]


def _otx(p: dict) -> list[Flag]:
    curated = _int(p.get("curated_pulse_count"))
    out = []
    if curated:
        out.append(_flag("otx", f"in {curated} curated pulse{'s' if curated != 1 else ''}", "warn"))
    if _int(p.get("reputation")) < 0:
        out.append(_flag("otx", f"reputation {p['reputation']}", "warn"))
    return out


def _spur_name(tag: Any, profiles: dict[str, str]) -> str:
    tag = str(tag or "")
    return profiles.get(tag.upper()) or tag.replace("_", " ").title().replace("Vpn", "VPN")


def spur_names(p: dict) -> dict[str, str]:
    """Spur tag -> service name from the payload's tag profiles."""
    return {str(x.get("tag") or "").upper(): str(x.get("name") or "")
            for x in p.get("service_profiles") or [] if isinstance(x, dict) and x.get("name")}


def spur_tunnel_text(t: dict, names: dict[str, str] | None = None) -> str:
    """What one Spur tunnel record says about the queried IP, in words.

    Checked live 2026-12-23: a tunnel listing `exits` was queried at its ENTRY server (Mullvad's published
    relay address lists the exit addresses); one listing `entries` was queried at the EXIT.  Spur marks every
    Tor relay `TOR_PROXY`, exit or not, so it never says which.  `anonymous: false` with no operator is a VPN
    server that is not an anonymity service (a home router, an office VPN)."""
    names = names or {}
    op_tag = str(t.get("operator") or "")
    kind = str(t.get("type") or "").upper()
    if op_tag.upper().startswith("TOR") or kind == "TOR":
        return "Tor node (relay or exit: Spur doesn't say which)"
    label = {"VPN": "VPN", "PROXY": "proxy", "": "tunnel"}.get(kind, kind.lower())
    op = _spur_name(op_tag, names) if op_tag else ""
    exits, entries = t.get("exits") or [], t.get("entries") or []
    if exits and not entries:
        role = f"{label} entry server"
    elif entries and not exits:
        role = f"{label} exit"
    else:
        role = f"{label} server" if label == "VPN" else label
    if t.get("anonymous"):
        text = f"anonymous {role}"
    elif t.get("anonymous") is False and not op:
        return f"{role}, not an anonymity service (no VPN provider named)"
    else:
        text = role
    if op:
        text += f" ({op})"
    if exits and not entries:
        n = t.get("exits_total") or len(exits)
        text += f": traffic leaves at {n} other IP{'s' if n != 1 else ''}"
    elif entries and not exits:
        n = t.get("entries_total") or len(entries)
        text += f": entered from {n} IP{'s' if n != 1 else ''}"
    return text


def spur_tunnel_tone(t: dict) -> str | None:
    return "warn" if t.get("anonymous") or str(t.get("operator") or "").upper().startswith("TOR") else None


def _spur(p: dict) -> list[Flag]:
    """Spur's own classification: tunnels at this IP, proxy networks its clients use, risk tags."""
    names = spur_names(p)
    out = []
    for t in p.get("tunnels") or []:
        if not isinstance(t, dict) or not (t.get("type") or t.get("operator")):
            continue
        out.append(_flag("spur", spur_tunnel_text(t, names), spur_tunnel_tone(t), p.get("data_date")))
    proxies = [_spur_name(x, names) for x in p.get("client_proxies") or []]
    if proxies:
        out.append(_flag("spur", "proxy networks seen on this IP: " + ", ".join(proxies), "warn", p.get("data_date")))
    risks = [str(r).replace("_", " ").lower() for r in p.get("risks") or []]
    if risks:
        out.append(_flag("spur", "Spur risk tags: " + ", ".join(risks), "warn", p.get("data_date")))
    return out


def _shodan(p: dict) -> list[Flag]:
    out = []
    for m in p.get("sslbl_matches") or []:
        if isinstance(m, dict):
            reason = m.get("reason") or m.get("listed") or "C2 certificate"
            out.append(_flag("shodan", f"abuse.ch SSLBL: certificate on port {m.get('port')} listed ({reason})", "bad"))
    return out


def _urlscan(p: dict) -> list[Flag]:
    verdict = p.get("verdict") if isinstance(p.get("verdict"), dict) else {}
    if verdict.get("malicious"):
        return [_flag("urlscan", "urlscan.io verdict: malicious"
                      + (f" ({', '.join(verdict.get('categories') or [])})" if verdict.get("categories") else ""), "bad")]
    return []


def _ripestat(p: dict) -> list[Flag]:
    if p.get("rpki_invalid"):
        return [_flag("ripestat", "RPKI invalid: the route's origin is not authorised by its ROA", "warn")]
    return []


def _torproject(p: dict) -> list[Flag]:
    if p.get("tor_exit"):
        return [_flag("torproject", "Tor exit relay: traffic from it comes from Tor users", "warn")]
    if p.get("tor_relay"):
        return [_flag("torproject", "Tor relay (not an exit)", None)]
    return []


_FLAGGERS: dict[str, Callable[[dict], list[Flag]]] = {
    "virustotal": _virustotal, "abuseipdb": _abuseipdb, "greynoise": _greynoise, "spamhaus": _spamhaus,
    "abusech": _abusech, "mxtoolbox": _mxtoolbox, "otx": _otx, "spur": _spur, "shodan": _shodan,
    "urlscan": _urlscan, "ripestat": _ripestat, "torproject": _torproject,
}


def provider_flags(provider: str, payload: Any) -> list[Flag]:
    """The provider's own verdicts on the indicator (empty for evidence-only providers and errors)."""
    if not isinstance(payload, dict) or (payload.get("error") and not payload.get("partial")):
        return []
    fn = _FLAGGERS.get(provider)
    try:
        return fn(payload) if fn else []
    except Exception:  # noqa: BLE001 - a malformed payload never breaks a report
        return []


def tone(provider: str, payload: Any) -> str | None:
    """The strongest tone among the provider's flags (headline colour), None when it has none."""
    tones = [f["tone"] for f in provider_flags(provider, payload) if f.get("tone")]
    return min(tones, key=lambda t: TONE_ORDER.get(t, 9)) if tones else None


def collect(providers: Any, order: list[str] | None = None) -> list[Flag]:
    """Flags of every provider in an enrichment result: detections and listings first, benign last."""
    if not isinstance(providers, dict):
        return []
    names = [n for n in (order or []) if n in providers] + [n for n in providers if n not in (order or [])]
    out = [f for name in names for f in provider_flags(name, providers.get(name))]
    return sorted(out, key=lambda f: TONE_ORDER.get(f.get("tone") or "", 1.5))
