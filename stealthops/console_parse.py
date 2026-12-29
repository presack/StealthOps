"""Console command parsing and small text helpers: pure functions, no I/O, no state.

Split out of console.py (whose run_console loop dispatches on these); console re-exports every
name, so `from stealthops.console import parse_pivot_command` keeps working.
"""

from __future__ import annotations

import re
from typing import Any

from stealthops.utils import refang


PIVOT_USAGE = {
    "reverse": ("usage: reverse <ns|mx|cname|whois> <value> [value2 ...] [since=YYYY-MM-DD] [first=YYYY-MM-DD] "
                "[before=YYYY-MM-DD] [lastbefore=YYYY-MM-DD]   (first/before = first seen inside that window, "
                "since/lastbefore = last seen inside it; dates or UTC times like 2026-01-16T02:00Z)"),
    "record": "usage: record <txt|ns|mx|cname> <value> [since=YYYY-MM-DD]   (quote TXT values with spaces)",
    "ct": "usage: ct <domain> [expired]",
    "mailauth": "usage: mailauth <domain> [dkim=selector1,selector2]",
    "shodan": ("usage: shodan history <ip> | shodan search <query> [page=N] | shodan count <query>\n"
               "       shodan scan <ip|domain> [wait] [cdn] | shodan scan status <id>"),
    "censys": ("usage: censys history <ip> [days=N] [pages=N] | censys search <query> [size=N] | "
               "censys count <query> [by=<field>] [n=N]"),
    "fp": ("usage: fp <favicon|html|title|headers|dom|jarm|cert|serial> <value> [count] [page=N]\n"
           "       fp <favicon|html|title> file=<sha256>   (hash computed from an evidence-store file)"),
    "urlscan": "usage: urlscan search <query> [distinct=domain|apex|ip] | urlscan result <uuid>",
    "case": ("usage: case open <name> [description] | case close | case list | case [show] [name] [tier=..] "
             "[type=..] [nonoise]\n       case tag <value> <pivot|detect|review|context> [note] | "
             "case add <value ...> [tier=..] [note=..]"),
    "export": "usage: export [json|csv|stix] [tier=pivot,detect] [noise] [raw] [case=<name>]",
    "wayback": ("usage: wb urls [domain] [n=N]   (archived URLs under the domain; slow, 25-60 s)\n"
                "       wb versions <url> [from=YYYYMMDD] [to=YYYYMMDD] [all|day] [n=N]\n"
                "       wb snap <url> <timestamp> [vs=<timestamp>] [body] [tag=<label>]   (archive.org only)"),
    "otx": "usage: otx pulse <id|link> [type=domain,ip] [n=N] [focus=<indicator> [confirm] [pages=N] [start=N]]",
    "spur": "usage: spur tag <TAG>   (e.g. spur tag PROTON_VPN: Spur's profile of a VPN / proxy service)",
    "whois": "usage: whois history <domain> [pages=N] [n=N] [ns=<suffix>,...] [all]   (VirusTotal historical WHOIS)",
    "baseline": "usage: baseline <name-pattern> [asn=N] [n=20] [observed=0.4] [since=YYYY-MM-DD] [max=N]",
}


def _split_options(tokens: list[str], allowed: set[str]) -> tuple[list[str], dict[str, str]]:
    words: list[str] = []
    opts: dict[str, str] = {}
    for token in tokens:
        key, sep, value = token.partition("=")
        if sep and key.lower() in allowed and value:
            opts[key.lower()] = value
        else:
            words.append(token)
    return words, opts


def tor_change_text(change: dict) -> str:
    """One or two lines for `tor new` / `tor new all`: old exit -> new exit, or why it failed."""
    scope = change.get("scope") or "this process"
    if not change.get("ok"):
        return f"[privacy] no new circuit ({scope}): {change.get('error') or 'Tor unavailable'}; nothing sent outside Tor"
    old = change.get("old_exit") or "unknown"
    new = change.get("new_exit") or "unknown"
    line = f"[privacy] Tor exit {old} -> {new}  ({scope})"
    if not change.get("changed") and change.get("old_exit"):
        line += "\n[privacy] same exit by chance (busy exits are picked often): run it again"
    return line


SHODAN_SCAN_USAGE = ("usage: shodan scan <ip|domain> [wait] [cdn]   (asks first; 1 scan credit per IP)\n"
                     "       shodan scan status <scan id>")


def parse_shodan_scan(parts: list[str], last_target: str = "") -> dict | str | None:
    """`shodan|sh scan ...` -> {"action": "submit", target, wait, include_cdn} | {"action": "status",
    scan_id} | usage string; None when the line isn't a scan command."""
    if len(parts) < 2 or parts[0].lower() not in ("shodan", "sh") or parts[1].lower() != "scan":
        return None
    rest = parts[2:]
    if rest and rest[0].lower() == "status":
        return {"action": "status", "scan_id": rest[1]} if len(rest) == 2 else SHODAN_SCAN_USAGE
    flags = {w.lower() for w in rest if w.lower() in ("wait", "cdn")}
    words = [w for w in rest if w.lower() not in ("wait", "cdn")]
    if len(words) > 1:
        return SHODAN_SCAN_USAGE
    target = refang(words[0]) if words else last_target
    if not target:
        return SHODAN_SCAN_USAGE
    return {"action": "submit", "target": target, "wait": "wait" in flags, "include_cdn": "cdn" in flags}


def shodan_scan_prompt_text(plan: dict) -> str:
    """The consent text shown before a scan is submitted (from a dry-run result)."""
    info = plan.get("plan") or {}
    ips = info.get("ips") or []
    left = info.get("scan_credits_left")
    budget_left = info.get("budget_remaining")
    lines = [f"Shodan on-demand scan of {len(ips)} IP(s): {', '.join(ips)}"]
    for item in info.get("skipped") or []:
        lines.append(f"  skipped {item.get('ip')}: {item.get('reason')}")
    lines.append(f"  cost: {info.get('credits_needed')} scan credit(s); account has "
                 f"{left if left is not None else 'unknown'} left"
                 + (f"; StealthOps budget {budget_left} left this month" if budget_left is not None else ""))
    lines.append("  Shodan's scanners (not this machine) contact the target, and the results go into")
    lines.append("  Shodan's public index. An out-of-schedule probe can tell a careful operator someone is looking.")
    return "\n".join(lines)


def shodan_account_line(accounts: list[dict]) -> str | None:
    """One line per Shodan key for the providers command: plan, query and scan credits left."""
    parts = []
    for a in accounts:
        if a.get("error"):
            parts.append(f"key {a.get('index')}: {a['error']}")
        else:
            parts.append(f"key {a.get('index')}: plan {a.get('plan') or '?'}, query credits {a.get('query_credits')}, "
                         f"scan credits {a.get('scan_credits')}")
    return ("  Shodan account: " + "; ".join(parts)) if parts else None


def vt_account_line(accounts: list[dict], local_day: int | None = None) -> str | None:
    """VirusTotal keys for the providers command: daily quota used / allowed per key."""
    parts = []
    for a in accounts:
        if a.get("error"):
            parts.append(f"key {a.get('index')}: {a['error']}")
            continue
        allowed = a.get("daily_allowed")
        label = "unlimited" if isinstance(allowed, int) and allowed >= 10_000_000 else allowed
        state = " (used up today)" if isinstance(allowed, int) and a.get("daily_used", 0) >= allowed else ""
        group = f" (group {a['group_daily_used']} today)" if isinstance(a.get("group_daily_used"), int) else ""
        parts.append(f"key {a.get('index')}: {a.get('daily_used')}/{label} today"
                     f"{' (public API)' if a.get('public') else ''}{state}{group}")
    if parts and local_day is not None:
        parts.append(f"{local_day} sent from this machine today")
    return ("  VirusTotal keys (VT's count): " + "; ".join(parts) + " (the key with the most quota left is used first)") if parts else None


def spur_account_line(accounts: list[dict]) -> str | None:
    """Spur keys for the providers command: queries left and tier (Spur's free /status)."""
    parts = []
    for a in accounts:
        if a.get("error"):
            parts.append(f"key {a.get('index')}: {a['error']}")
        else:
            left = a.get("queries_remaining")
            left = f"{left:,}" if isinstance(left, int) else left
            parts.append(f"key {a.get('index')}: {left} queries left, tier {a.get('tier')}"
                         f"{'' if a.get('active') is not False else ' (inactive)'}")
    return ("  Spur: " + "; ".join(parts)) if parts else None


def parse_pivot_command(parts: list[str], last_target: str = "") -> tuple[str, dict] | str | None:
    """Map a console line to (service method, kwargs) for the pivot commands; a str is a usage
    or error message; None means "not a pivot command" (e.g. `shodan <ip>` = provider lookup)."""
    if not parts:
        return None
    cmd = parts[0].lower()
    sub = parts[1].lower() if len(parts) > 1 else ""
    if cmd in ("shodan", "sh") and sub in ("history", "search", "count"):
        cmd = "shodan"
    elif cmd in ("censys", "cs") and sub in ("history", "search", "count", "bulk"):
        cmd = "censys"
    elif cmd in ("urlscan", "us") and sub in ("search", "result"):
        cmd = "urlscan"
    elif cmd in ("case", "cases", "export", "baseline"):
        return _parse_case_command(cmd, parts)
    elif cmd in ("fp", "fingerprint"):
        return _parse_fingerprint(parts)
    elif cmd in ("mb", "bazaar", "malwarebazaar"):
        if len(parts) != 2:
            return "usage: mb <md5|sha1|sha256>   (MalwareBazaar sample report, abuse.ch key)"
        return "bazaar_file", {"file_hash": parts[1]}
    elif cmd in ("ha", "hybrid", "hybridanalysis", "hafile") and len(parts) == 2 and \
            re.fullmatch(r"(?i)[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", parts[1]):
        return "ha_file", {"file_hash": parts[1]}   # `ha <domain|ip>` stays a provider lookup
    elif cmd in ("tg", "triage") and len(parts) == 2 and \
            re.fullmatch(r"(?i)[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128}", parts[1]):
        return "triage_file", {"file_hash": parts[1]}   # `tg <domain|ip>` stays a provider lookup
    elif cmd in ("pdns", "dnshistory"):
        words, opts = _split_options(parts[1:], {"scope", "types", "n"})
        name = refang(words[0]) if words else last_target
        scope = opts.get("scope", "both").lower()
        if not name or scope not in ("name", "subdomains", "both"):
            return ("usage: pdns [name] [scope=name|subdomains|both] [types=NS,MX] [n=25]   "
                    "(passive DNS history; DNSDB, else Mnemonic)")
        kwargs = {"name": name, "scope": scope}
        if opts.get("types"):
            kwargs["rrtype"] = opts["types"]
        if opts.get("n", "").isdigit():
            kwargs["rrset_limit"] = int(opts["n"])
        return "dns_history", kwargs
    elif cmd == "job":
        if len(parts) != 2:
            return "usage: job <id>   (progress and results of a running sweep or bulk job)"
        return "bulk_status", {"job_id": parts[1]}
    elif cmd in ("vtsweep", "sweep"):
        args = parts[1:]
        force = any(a.lower() == "force" for a in args)
        args = [a for a in args if a.lower() != "force"]
        if not args:
            return ("usage: vtsweep <hash|domain|ip>[,more] [relationship] [force]   "
                    "(new items since the last sweep; default relationship itw_urls)")
        rel = args[1] if len(args) > 1 else "itw_urls"
        return "vt_relations_sweep", {"targets": args[0], "relationship": rel, "force": force, "wait_seconds": 120}
    elif cmd in ("vts", "vtsearch"):
        from stealthops.service.vt_search_tools import QUERY_KINDS
        if len(parts) < 2:
            return ("usage: vts <VT Intelligence query>   or   vts <kind> <value>   "
                    f"(kinds: {', '.join(QUERY_KINDS)})")
        if parts[1].lower() in QUERY_KINDS and len(parts) >= 3:
            return "vt_search", {"kind": parts[1].lower(), "value": " ".join(parts[2:])}
        return "vt_search", {"query": " ".join(parts[1:])}
    elif cmd in ("batches", "batch"):
        opts = {k.lower(): v for k, v in (a.split("=", 1) for a in parts[1:] if "=" in a)}
        names = ",".join(a for a in parts[1:] if "=" not in a)
        if not names:
            return ("usage: batches <d1,d2,...> [known=d3,d4] [window=3] [small=50]   "
                    "(which domains were registered together)")
        kwargs: dict = {"domains": names, "wait_seconds": 120}
        if opts.get("known"):
            kwargs["known"] = opts["known"]
        for key, name in (("window", "window_days"), ("small", "small_pair_max")):
            if opts.get(key, "").isdigit():
                kwargs[name] = int(opts[key])
        return "registration_batches", kwargs
    elif cmd in ("mp", "malpedia"):
        words = [w for w in parts[1:] if w]
        sub_word = words[0].lower() if words else ""
        if sub_word in ("family", "actor") and len(words) > 1:
            name = " ".join(words[1:])
            return ("malware_family", {"name": name}) if sub_word == "family" else ("threat_actor", {"name": name})
        if words and re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{64}", words[0]):
            return "malpedia_sample", {"file_hash": words[0].lower()}
        if words and sub_word not in ("family", "actor"):
            return "malware_family", {"name": " ".join(words)}
        return ("usage: mp family <name>  |  mp actor <name>  |  mp <md5|sha256> (needs MALPEDIA_API_KEY)   "
                "(Malpedia: family / actor reference; no IP or domain search)")
    elif cmd in ("comove", "co-move"):
        opts = {k.lower(): v for k, v in (a.split("=", 1) for a in parts[1:] if "=" in a)}
        names = ",".join(refang(a) for a in parts[1:] if "=" not in a)
        if opts.get("job"):
            kwargs = {"job_id": opts["job"]}
        elif not (names or opts.get("from") or opts.get("case")):
            return ("usage: comove <name1,name2,...> [from=apex1,apex2] [case=<name>] [per=10] [controls=c1,c2] "
                    "[window=6] [min=2]   (did these names move to the same new IP together? from/case expand "
                    "apex domains into host names seen in passive DNS; hours; min = shared moves to link a pair)   "
                    "comove job=<id> [window=] [min=]  re-groups a finished job without new queries")
        else:
            kwargs = {"wait_seconds": 120}
            if names:
                kwargs["names"] = names
            if opts.get("from"):
                kwargs["names_from"] = refang(opts["from"])
            if opts.get("case"):
                kwargs["case"] = opts["case"]
            if opts.get("per"):
                if not opts["per"].isdigit():
                    return "comove: per= must be a whole number (host names per apex domain)"
                kwargs["per_apex"] = int(opts["per"])
        if opts.get("controls"):
            kwargs["controls"] = refang(opts["controls"])
        try:
            if opts.get("window"):
                kwargs["window_hours"] = float(opts["window"])
        except ValueError:
            return "comove: window= must be a number of hours"
        if opts.get("min"):
            if not opts["min"].isdigit():
                return "comove: min= must be a whole number (shared moves a pair needs to be linked)"
            kwargs["min_shared"] = int(opts["min"])
        return "comove", kwargs
    elif cmd in ("nsmove", "ns-move", "nscomove"):
        opts = {k.lower(): v for k, v in (a.split("=", 1) for a in parts[1:] if "=" in a)}
        words = [refang(a) for a in parts[1:] if "=" not in a]
        around = opts.get("at") or opts.get("around")
        if len(words) != 2 or not around:
            return ("usage: nsmove <old1,old2> <new1,new2> at=<YYYY-MM-DD[THH:MMZ]> [window=24] [depart=48] "
                    "[verify=N] [controls=off]   (domains that left the old name server pair and arrived on "
                    "the new one together; DNSDB)")
        kwargs = {"from_pair": words[0], "to_pair": words[1], "around": around}
        try:
            if opts.get("window"):
                kwargs["window_hours"] = float(opts["window"])
            if opts.get("depart"):
                kwargs["departure_hours"] = float(opts["depart"])
        except ValueError:
            return "nsmove: window= and depart= are hours"
        if opts.get("verify"):
            if not opts["verify"].isdigit():
                return "nsmove: verify= must be a whole number"
            kwargs["verify"] = int(opts["verify"])
        if opts.get("controls", "").lower() in ("off", "no", "false", "0"):
            kwargs["controls"] = False
        return "ns_comove", kwargs
    elif cmd in ("samples", "contacts"):
        target = parts[1] if len(parts) == 2 else (last_target if len(parts) == 1 else "")
        if not target:
            return "usage: samples <domain|ip|url>   (malware that contacted it: VT, Hybrid Analysis, Triage, abuse.ch)"
        return "malware_contacts", {"target": target}
    elif cmd == "similar":
        if len(parts) < 3:
            return ("usage: similar <kind> <value>   kinds: imphash tlsh dhash_icon ssdeep similar_to family tag yara "
                    "signer issuer serial clamav filename gimphash telfhash authentihash")
        return "similar_samples", {"kind": parts[1].lower(), "value": " ".join(parts[2:])}
    elif cmd in ("file", "hash"):
        if len(parts) != 2 or not re.fullmatch(r"(?i)[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", parts[1]):
            return "usage: file <md5|sha1|sha256>   (every malware source with a key, side by side)"
        return "file_lookup", {"file_hash": parts[1]}
    elif cmd == "otx" and sub == "pulse":
        words, opts = _split_options(parts[2:], {"type", "n", "focus", "pages", "start"})
        confirm = "confirm" in [w.lower() for w in words]
        words = [w for w in words if w.lower() != "confirm"]
        if len(words) != 1:
            return PIVOT_USAGE["otx"]
        kwargs: dict = {"pulse_id": words[0]}
        if opts.get("focus"):
            kwargs["focus"] = refang(opts["focus"])
            if confirm:
                kwargs["confirm"] = True
            if opts.get("pages", "").isdigit():
                kwargs["focus_max_pages"] = int(opts["pages"])
            if opts.get("start", "").isdigit():
                kwargs["focus_start_page"] = int(opts["start"])
        if opts.get("type"):
            kwargs["types"] = opts["type"]
        if opts.get("n", "").isdigit():
            kwargs["limit"] = int(opts["n"])
        return "otx_pulse", kwargs
    elif cmd in ("as-sets", "assets", "as-set"):
        words, opts = _split_options(parts[1:], {"via"})
        words = words or ([last_target] if last_target else [])
        if len(words) != 1 or not re.fullmatch(r"(?i)(?:AS)?\d+", words[0]):
            return ("usage: as-sets <ASN> [via=<as-set|maintainer|ORG-|name>,..]   (RIPE database as-sets "
                    "listing it, with dates; peers naming it)")
        kwargs = {"asn": words[0]}
        if opts.get("via"):
            kwargs["candidates"] = [v.strip() for v in opts["via"].split(",") if v.strip()]
        return "asn_as_sets", kwargs
    elif cmd in ("spur", "sr") and sub == "tag":
        if len(parts) != 3:
            return PIVOT_USAGE["spur"]
        return "spur_tag", {"tag": parts[2]}
    elif cmd in ("wb", "wayback", "ar") and sub in ("urls", "url", "versions", "ver", "snap", "snapshot"):
        return _parse_wayback(sub, parts[2:], last_target)
    elif cmd in ("whois", "wh") and sub in ("history", "hist"):
        words, opts = _split_options(parts[2:], {"pages", "n", "ns"})
        flags = {w.lower() for w in words if w.lower() == "all"}
        words = [w for w in words if w.lower() != "all"]
        if len(words) > 1:
            return PIVOT_USAGE["whois"]
        domain = refang(words[0]) if words else last_target
        if not domain:
            return PIVOT_USAGE["whois"]
        kwargs = {"domain": domain}
        if opts.get("pages", "").isdigit():
            kwargs["max_pages"] = int(opts["pages"])
        if opts.get("n", "").isdigit():
            kwargs["limit"] = int(opts["n"])
        if "all" in flags:
            kwargs["all_contacts"] = True
        if opts.get("ns"):
            kwargs["ns_filter"] = opts["ns"]
        return "whois_history", kwargs
    elif cmd in ("mailauth", "emailauth"):
        words, opts = _split_options(parts[1:], {"dkim"})
        domain = refang(words[0]) if words else last_target
        if not domain:
            return PIVOT_USAGE["mailauth"]
        kwargs = {"domain": domain}
        if opts.get("dkim"):
            kwargs["dkim_selectors"] = [s for s in opts["dkim"].split(",") if s.strip()]
        return "email_auth", kwargs
    elif cmd not in ("reverse", "record", "ct"):
        return None
    if cmd == "reverse":
        words, opts = _split_options(parts[2:], {"since", "first", "before", "lastbefore", "max"})
        if sub not in ("ns", "mx", "cname", "whois") or not words:
            return PIVOT_USAGE["reverse"]
        values = [refang(w) for w in words]
        kwargs: dict = {"kind": sub, "query": values if len(values) > 1 else values[0]}
        if opts.get("since"):
            kwargs["seen_after"] = opts["since"]
        if opts.get("first"):
            kwargs["first_seen_after"] = opts["first"]
        if opts.get("before"):
            kwargs["first_seen_before"] = opts["before"]
        if opts.get("lastbefore"):
            kwargs["last_seen_before"] = opts["lastbefore"]
        if opts.get("max", "").isdigit():
            kwargs["max_results"] = int(opts["max"])
        return "reverse_lookup", kwargs
    if cmd == "record":
        words, opts = _split_options(parts[2:], {"since"})
        if sub not in ("txt", "ns", "mx", "cname") or not words:
            return PIVOT_USAGE["record"]
        value = " ".join(words) if sub == "txt" else refang(words[0])
        kwargs = {"rtype": sub, "value": value}
        if opts.get("since"):
            kwargs["seen_after"] = opts["since"]
        return "record_search", kwargs
    if cmd == "ct":
        words = [w for w in parts[1:] if w.lower() != "expired"]
        domain = refang(words[0]) if words else last_target
        if not domain:
            return PIVOT_USAGE["ct"]
        return "ct_search", {"domain": domain, "include_expired": any(w.lower() == "expired" for w in parts[1:])}
    if cmd == "censys":
        words, opts = _split_options(parts[2:], {"days", "pages", "size", "by", "n", "window", "controls", "min"})
        if sub == "bulk":
            ips = ",".join(refang(w) for w in words)
            if not ips:
                return ("usage: censys bulk <ip1,ip2,...> [days=30] [pages=3] [window=6] [controls=ip,ip] [min=1]   "
                        "(short Censys histories + IPs whose service changed the same way together; credits planned "
                        "first)")
            kwargs = {"ips": ips, "wait_seconds": 120}
            for key, name in (("days", "days"), ("pages", "max_pages"), ("min", "min_shared")):
                if opts.get(key, "").isdigit():
                    kwargs[name] = int(opts[key])
            if opts.get("controls"):
                kwargs["controls"] = refang(opts["controls"])
            try:
                if opts.get("window"):
                    kwargs["window_hours"] = float(opts["window"])
            except ValueError:
                return "censys bulk: window= must be a number of hours"
            return "censys_history_bulk", kwargs
        if sub == "history":
            ip = refang(words[0]) if words else last_target
            if not ip:
                return PIVOT_USAGE["censys"]
            kwargs = {"ip": ip}
            if opts.get("days", "").isdigit():
                kwargs["days"] = int(opts["days"])
            if opts.get("pages", "").isdigit():
                kwargs["max_pages"] = int(opts["pages"])
            return "censys_history", kwargs
        if not words:
            return PIVOT_USAGE["censys"]
        kwargs = {"query": " ".join(words)}
        if sub == "count":
            if opts.get("by"):
                kwargs["by"] = opts["by"]
                if opts.get("n", "").isdigit():
                    kwargs["buckets"] = int(opts["n"])
            else:
                kwargs["count_only"] = True
        elif opts.get("size", "").isdigit():
            kwargs["page_size"] = int(opts["size"])
        return "censys_search", kwargs
    if cmd == "shodan":
        words, opts = _split_options(parts[2:], {"page"})
        if sub == "history":
            ip = refang(words[0]) if words else last_target
            return ("shodan_history", {"ip": ip}) if ip else PIVOT_USAGE["shodan"]
        if not words:
            return PIVOT_USAGE["shodan"]
        kwargs = {"query": " ".join(words), "count_only": sub == "count"}
        if opts.get("page", "").isdigit():
            kwargs["page"] = int(opts["page"])
        return "shodan_search", kwargs
    words, opts = _split_options(parts[2:], {"distinct"})
    if not words:
        return PIVOT_USAGE["urlscan"]
    if sub == "result":
        return "urlscan_result", {"uuid": words[0]}
    kwargs = {"query": " ".join(words)}
    if opts.get("distinct"):
        kwargs["distinct"] = opts["distinct"]
    return "urlscan_search", kwargs


FP_KINDS = {"favicon": "favicon", "html": "html_hash", "html_hash": "html_hash", "title": "title_hash",
            "title_hash": "title_hash", "headers": "headers_hash", "headers_hash": "headers_hash",
            "dom": "dom_hash", "dom_hash": "dom_hash", "jarm": "jarm", "cert": "cert_sha256",
            "cert_sha256": "cert_sha256", "serial": "cert_serial", "cert_serial": "cert_serial"}


def _parse_fingerprint(parts: list[str]) -> tuple[str, dict] | str:
    """fp <kind> <value> [count] [page=N]  |  fp <kind> file=<sha256>  -> fingerprint_search."""
    kind = FP_KINDS.get(parts[1].lower()) if len(parts) > 1 else None
    words, opts = _split_options(parts[2:], {"page", "file"})
    count_only = any(w.lower() == "count" for w in words)
    words = [w for w in words if w.lower() != "count"]
    if not kind or not (words or opts.get("file")) or (words and opts.get("file")):
        return PIVOT_USAGE["fp"]
    kwargs: dict = {"kind": kind, "count_only": count_only}
    if opts.get("file"):
        kwargs["evidence_sha256"] = opts["file"].lower()
    else:
        kwargs["value"] = " ".join(words)
    if opts.get("page", "").isdigit():
        kwargs["page"] = int(opts["page"])
    return "fingerprint_search", kwargs


def _parse_wayback(sub: str, tokens: list[str], last_target: str = "") -> tuple[str, dict] | str:
    """wb versions <url> [from=] [to=] [all|day] [n=N]  |  wb snap <url> <ts> [vs=<ts>] [body] [tag=..]."""
    if sub in ("urls", "url"):
        words, opts = _split_options(tokens, {"n"})
        domain = refang(words[0]) if len(words) == 1 else (last_target if not words else "")
        if not domain:
            return PIVOT_USAGE["wayback"]
        kwargs = {"domain": domain}
        if opts.get("n", "").isdigit():
            kwargs["limit"] = int(opts["n"])
        return "wayback_urls", kwargs
    if sub in ("versions", "ver"):
        words, opts = _split_options(tokens, {"from", "to", "n"})
        flags = {w.lower() for w in words if w.lower() in ("all", "day")}
        words = [w for w in words if w.lower() not in ("all", "day")]
        if len(words) != 1:
            return PIVOT_USAGE["wayback"]
        kwargs: dict = {"url": refang(words[0])}
        if opts.get("from"):
            kwargs["from_date"] = opts["from"]
        if opts.get("to"):
            kwargs["to_date"] = opts["to"]
        if "all" in flags:
            kwargs["collapse"] = "none"
        elif "day" in flags:
            kwargs["collapse"] = "timestamp:8"
        if opts.get("n", "").isdigit():
            kwargs["limit"] = int(opts["n"])
        return "wayback_versions", kwargs
    words, opts = _split_options(tokens, {"vs", "tag"})
    body = any(w.lower() == "body" for w in words)
    words = [w for w in words if w.lower() != "body"]
    if len(words) != 2:
        return PIVOT_USAGE["wayback"]
    kwargs = {"url": refang(words[0]), "timestamp": words[1], "include_body": body}
    if opts.get("vs"):
        kwargs["compare_to"] = opts["vs"]
    if opts.get("tag"):
        kwargs["evidence_tag"] = opts["tag"]
    return "wayback_snapshot", kwargs


_OFFSET_METHODS = {"otx_pulse", "reverse_lookup", "record_search", "ct_search", "urlscan_result", "case_show"}


CASE_TIERS = ("pivot", "detect", "review", "context")


def _parse_case_command(cmd: str, parts: list[str]) -> tuple[str, dict] | str:
    sub = parts[1].lower() if len(parts) > 1 else ""
    if cmd == "cases" or (cmd == "case" and sub == "list"):
        return "case_list", {}
    if cmd == "export":
        words, opts = _split_options(parts[1:], {"tier", "case"})
        fmt = next((w.lower() for w in words if w.lower() in ("csv", "stix")), "json")
        kwargs: dict = {"format": fmt,
                        "include_noise": any(w.lower() == "noise" for w in words),
                        "defang": not any(w.lower() == "raw" for w in words)}
        if opts.get("tier"):
            kwargs["tiers"] = [t.strip().lower() for t in opts["tier"].split(",") if t.strip()]
        if opts.get("case"):
            kwargs["name"] = opts["case"]
        unknown = [w for w in words if w.lower() not in ("csv", "json", "stix", "noise", "raw")]
        return PIVOT_USAGE["export"] if unknown else ("export", kwargs)
    if cmd == "baseline":
        words, opts = _split_options(parts[1:], {"asn", "n", "observed", "since", "max", "basis"})
        if len(words) != 1:
            return PIVOT_USAGE["baseline"]
        kwargs = {"name_pattern": words[0]}
        if opts.get("asn"):
            kwargs["asn"] = opts["asn"].upper().removeprefix("AS")
        for key, arg in (("n", "n"), ("max", "max_queries")):
            if opts.get(key, "").isdigit():
                kwargs[arg] = int(opts[key])
        if opts.get("observed"):
            kwargs["observed"] = opts["observed"]
        if opts.get("since"):
            kwargs["seen_after"] = opts["since"]
        if opts.get("basis"):
            kwargs["observed_basis"] = opts["basis"]
        return "baseline_check", kwargs
    # case ...
    if sub in ("", "show"):
        words, opts = _split_options(parts[2:], {"tier", "type"})
        kwargs = {"include_noise": not any(w.lower() == "nonoise" for w in words)}
        names = [w for w in words if w.lower() != "nonoise"]
        if names:
            kwargs["name"] = " ".join(names)
        if opts.get("tier"):
            kwargs["tiers"] = [t.strip().lower() for t in opts["tier"].split(",") if t.strip()]
        if opts.get("type"):
            kwargs["type"] = opts["type"].lower()
        return "case_show", kwargs
    if sub == "open":
        if len(parts) < 3:
            return PIVOT_USAGE["case"]
        return "case_open", {"name": parts[2], "description": " ".join(parts[3:]) or None}
    if sub == "close":
        return "case_close", {}
    if sub == "tag":
        if len(parts) < 4 or parts[3].lower() not in CASE_TIERS:
            return PIVOT_USAGE["case"]
        return "case_tag", {"value": refang(parts[2]), "tier": parts[3].lower(), "note": " ".join(parts[4:]) or None}
    if sub == "add":
        words, opts = _split_options(parts[2:], {"tier", "note"})
        if not words:
            return PIVOT_USAGE["case"]
        kwargs = {"values": [refang(w) for w in " ".join(words).replace(",", " ").split()]}
        if opts.get("tier"):
            kwargs["tier"] = opts["tier"].lower()
        if opts.get("note"):
            kwargs["note"] = opts["note"]
        return "case_add", kwargs
    return PIVOT_USAGE["case"]


def next_page(last: dict) -> tuple[str, dict] | None:
    """(method, kwargs) for the next page of the last pivot result, or None."""
    result = last.get("result") or {}
    kwargs = dict(last.get("kwargs") or {})
    method = last.get("method")
    if result.get("next_offset") is not None and method in _OFFSET_METHODS:
        kwargs["offset"] = result["next_offset"]
        return method, kwargs
    if result.get("next_indicator_offset") is not None and method == "otx_pulse":
        kwargs.update(indicator_offset=result["next_indicator_offset"], offset=0)
        return method, kwargs
    if result.get("next_cursor") and method in ("urlscan_search", "censys_search", "wayback_versions",
                                                     "whois_history", "vt_search"):
        kwargs["cursor"] = result["next_cursor"]
        return method, kwargs
    if result.get("next_page") and method in ("shodan_search", "fingerprint_search"):
        kwargs["page"] = result["next_page"]
        return method, kwargs
    return None


# Handler outcomes for ConsoleSession (console.py / console_cmds): None = not this command.
class _Exit:
    """A handler asks run() to return this exit code."""

    __slots__ = ("code",)

    def __init__(self, code: Any) -> None:
        self.code = code


_HANDLED = object()  # a handler ran the command: back to the prompt
