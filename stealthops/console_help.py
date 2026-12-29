"""Console help text as data (no project imports): `help` = core commands, `help advanced` = the pivot
and investigation tools (mostly driven by Claude through MCP), `help <command>` = one command."""
from __future__ import annotations

from typing import Callable

CORE, ADVANCED = "core", "advanced"

# (section title, note, [(tier, command, [description lines])])
SECTIONS: list[tuple[str, str, list[tuple[str, str, list[str]]]]] = [
    ("Query", "", [
        (CORE, "<target>", ["run lookup (IP, domain, ASN, or URL)",
                            "defanged indicators accepted (e.g. 8.8[.]8.8, example[.]com)"]),
        (CORE, "last [clear]", ["show or clear last successful target"]),
        (CORE, "reload", ["re-run last query bypassing 6h cache"]),
        (CORE, "full", ["re-display last result with all truncation removed"]),
    ]),
    ("Enrichment", "", [
        (CORE, "enrich <all|off|provider,...>", ["set persistent enrichment mode"]),
        (CORE, "all [target]", ["run all providers now (uses last target if omitted)",
                                "on-demand providers (vl = Validin) are skipped; name them directly"]),
        (CORE, "<provider> [target]", ["run single provider (uses last target if omitted)"]),
        (CORE, "providers", ["provider status, keys, aliases, and session usage"]),
        (CORE, "m365 [domain]", ["Microsoft 365 tenant + Google Workspace check (free, no key)"]),
        (ADVANCED, "vtrel [target] [rel ...]", ["VirusTotal relationships (files <-> domains/IPs; hash pivots)"]),
        (ADVANCED, "vtfile <hash> [behaviour|full]", ["VirusTotal file report; behaviour = sandbox activity + RAT config,",
                                                      "full = also every per-sandbox report"]),
        (ADVANCED, "vtdl <hash>", ["Download a sample from VirusTotal to the evidence store (asks first)"]),
    ]),
    ("Pivots", "(passive, third-party only; budgets apply)", [
        (CORE, "pdns [name] [scope=..]", ["passive DNS history: scope=name|subdomains|both, types=NS,MX"]),
        (CORE, "reverse <ns|mx|cname|whois> <v>", ["domains sharing a nameserver / MX / CNAME target / registrant;",
                                                    "two values = intersection; since= first= YYYY-MM-DD,",
                                                    "before= (first seen before), lastbefore= (last seen before)"]),
        (CORE, "record <txt|ns|mx|cname> <v>", ["domains whose record has this exact value (quote TXT)"]),
        (CORE, "ct [domain] [expired]", ["certificate transparency (crt.sh): names + issuers"]),
        (CORE, "mailauth [domain] [dkim=s1,s2]", ["DMARC / SPF / TLS-RPT / MTA-STS / BIMI as leads, DKIM keys, DNSSEC"]),
        (CORE, "whois history <domain>", ["dated WHOIS snapshots (VirusTotal): registrar at creation,",
                                          "transfers, re-registration, privacy; pages=N for older, all",
                                          "ns=<suffix> = registrar while on those name servers"]),
        (CORE, "more", ["next page of the last pivot or case result"]),
        (ADVANCED, "shodan history [ip]", ["per-port history (free)"]),
        (ADVANCED, "shodan search|count <query>", ["Shodan search (count is free; a page may cost a credit)"]),
        (ADVANCED, "shodan scan <ip|domain> [wait]", ["ask Shodan to scan now (asks first; 1 scan credit per IP;",
                                                      "Shodan contacts the target; results become public)"]),
        (ADVANCED, "shodan scan status <id>", ["scan progress, and the services found once DONE (free)"]),
        (ADVANCED, "censys history [ip] [days=90]", ["Censys timeline: port spans, names that resolved here",
                                                     "(1 credit per 100 events; pages=N caps it, default 6)"]),
        (ADVANCED, "censys bulk <ip,ip..> [window=6]", ["short histories of many IPs + IPs whose title / cert / server",
                                                       "changed the same way together (controls=, days=, pages=)"]),
        (ADVANCED, "mp family|actor <name>", ["Malpedia: what a malware family / threat actor is (aliases,",
                                              "attribution, reports, YARA rules); mp <hash> with a key"]),
        (ADVANCED, "censys search <query>", ["Censys hosts / web properties / certs (1 credit a page)"]),
        (ADVANCED, "censys count <query> [by=f]", ["total, or value counts by a field (1 credit)"]),
        (ADVANCED, "fp <kind> <value> [count]", ["Shodan hosts sharing a fingerprint (favicon, html, title,",
                                                 "headers, dom, jarm, cert, serial); file=<sha256> hashes a",
                                                 "saved evidence file; count is free, a page may cost a credit"]),
        (ADVANCED, "urlscan search <query>", ["search existing urlscan.io scans (never submits)"]),
        (ADVANCED, "urlscan result <uuid>", ["stored scan: page, scripts, trackers, decoded payloads"]),
        (ADVANCED, "wb urls [domain] [n=N]", ["archived URLs under a domain + subdomains (Wayback; slow,",
                                              "25-60 s: lookups show only the archive timeline)"]),
        (ADVANCED, "wb versions <url> [all|day]", ["archived versions of one URL (Wayback, archive.org only):",
                                                   "content changes by digest; from= to= YYYYMMDD, n=N"]),
        (ADVANCED, "wb snap <url> <ts> [vs=<ts>]", ["one archived capture -> evidence store (+ text diff vs",
                                                    "another capture); body shows the text"]),
        (ADVANCED, "otx pulse <id> [type=..] [n=N]", ["one OTX pulse: description, references, indicators",
                                                      "(co-listed = a lead, not a link); type=domain,ip;",
                                                      "focus=<ip|domain> says why it is linked (confirm =",
                                                      "check the pulse's domains in passive DNS;",
                                                      "pages=N start=N for pulses over 30,000 indicators)"]),
        (ADVANCED, "as-sets <ASN> [via=<lead>,..]", ["RIPE database: as-sets that list or listed the ASN",
                                                     "(dated, with maintainer), peers naming it; via= checks",
                                                     "as-sets, maintainers, orgs or names whose objects no",
                                                     "longer list it; automatic for ASNs with no holder"]),
        (ADVANCED, "spur tag <TAG>", ["Spur's profile of a VPN / proxy service (PROTON_VPN, NEXUS_PROXY)"]),
        (ADVANCED, "vts <query> | vts <kind> <v>", ["VirusTotal Intelligence search (behaviour:, content:, ...)"]),
        (ADVANCED, "vtsweep <target> [rel] [force]", ["VirusTotal relationship items new since the last sweep",
                                                      "(default itw_urls)"]),
        (ADVANCED, "batches <d1,d2..> [known=..]", ["domains registered together (NS pair, registrar, dates)"]),
        (ADVANCED, "comove <n1,n2..> [controls=..]", ["names that moved to one new IP together (window=6 hours,",
                                                      "min=2 shared moves per linked pair); comove job=<id> min=3 re-groups;",
                                                      "from=<apex,..> / case=<name> [per=10] expand to host names"]),
        (ADVANCED, "nsmove <old> <new> at=<time>", ["domains that left one NS pair (a1,a2) and arrived on another",
                                                           "together (DNSDB; window=24 h, verify=N, controls=off)"]),
        (ADVANCED, "job <id>", ["progress / results of a sweep or batch job still running"]),
        (ADVANCED, "baseline <pattern> [asn=N]", ["how often a name shows up on random IPs (DNSDB; n=20 default)"]),
    ]),
    ("Malware", "(file hashes and samples; third-party only)", [
        (CORE, "<hash> / file <hash>", ["every malware source with a key side by side",
                                        "(VirusTotal, MalwareBazaar, Hybrid Analysis, Triage)"]),
        (CORE, "samples [domain|ip|url]", ["malware that contacted / was served from it",
                                           "(VirusTotal, HA, Triage, ThreatFox, URLhaus)"]),
        (ADVANCED, "mb <hash>", ["MalwareBazaar report (family, signer, YARA, vendors) + YARAify"]),
        (ADVANCED, "ha <hash>", ["Hybrid Analysis sandbox report (hosts, dropped files, ATT&CK)"]),
        (ADVANCED, "tg <hash>", ["Triage (tria.ge) sandbox report, extracted config (C2, botnet)"]),
        (ADVANCED, "similar <kind> <value>", ["sibling samples: imphash, tlsh, dhash_icon, signer, serial,",
                                              "yara, family, similar_to, ..."]),
    ]),
    ("Case", "(local case store: entities from every result while a case is open)", [
        (CORE, "case open <name> [description]", ["open or resume a case (prompt shows it)"]),
        (CORE, "case close | case list", ["stop recording / list cases"]),
        (CORE, "case [show] [tier=..] [type=..]", ["entities with tiers (pivot, detect, review, context)"]),
        (ADVANCED, "case tag <value> <tier> [note]", ["set an entity's tier (your tier is kept)"]),
        (ADVANCED, "case add <value ...> [tier=..]", ["add indicators by hand"]),
        (CORE, "export [csv|stix] [tier=..] [raw]", ["write the case to a file (defanged unless raw;",
                                                     "stix = STIX 2.1 for MISP / OpenCTI)"]),
    ]),
    ("Keys", "", [
        (CORE, "set-key [provider key]", ["add or update API key (no args = wizard)"]),
        (CORE, "delete-key <provider>", ["remove a key"]),
    ]),
    ("Output", "", [
        (CORE, "report [target] [path]", ["save PDF report (default: ~/Downloads)"]),
        (CORE, "bulk [target,target,...]", ["triage indicators to CSV — inline list, file path, or paste mode"]),
        (CORE, "headers <on|off>", ["toggle HTTP header inspection (contacts the target)"]),
        (CORE, "headers [target]", ["show headers for last/given target (background via Tor)"]),
        (ADVANCED, "json <on|off>", ["toggle JSON output"]),
    ]),
    ("Routing", "", [
        (CORE, "mode <public|stealth|strict>", ["switch routing mode:",
                                                "  public  - everything direct (DNS via DoH)",
                                                "  stealth - target contact (headers) via Tor; rest direct [default]",
                                                "  strict  - target, DNS, RDAP and lookups via Tor; slower"]),
        (CORE, "passive <on|off>", ["third-party sources only: skip live DNS, PTR, headers and",
                                    "providers that query the target's nameservers (MXToolbox)"]),
        (CORE, "tor install|status", ["Tor runtime management"]),
        (ADVANCED, "block <on|off>", ["when Tor is down: on = Tor-routed steps fail; off = strict-mode",
                                      "DNS/RDAP/tenant go direct with a warning. 'mode strict' turns it",
                                      "on (leaving strict restores it); header fetches never go direct"]),
        (ADVANCED, "tor new", ["new Tor circuits (normally a new exit) for this console only"]),
        (ADVANCED, "tor new all", ["NEWNYM: new circuits for every program using this Tor"]),
    ]),
    ("Session", "", [
        (CORE, "web [host] [port]", ["start web server in background"]),
        (CORE, "mcp [setup|test|remove]", ["MCP server for Claude: registration + flags; setup asks about",
                                           "active tools/downloads/mode, test = start-up self-test"]),
        (CORE, "status  (or Enter)", ["routing, Tor (proxy + exit IP), provider readiness"]),
        (CORE, "clear  (or Ctrl-L)", ["clear the screen"]),
        (CORE, "version / update", ["utility commands"]),
        (CORE, "exit", ["quit"]),
    ]),
]

CMD_WIDTH = 31
_ALIASES = {"wh": "whois", "wayback": "wb", "ar": "wb", "file": "<hash>", "hash": "<hash>", "sr": "spur",
            "triage": "tg", "bazaar": "mb", "emailauth": "mailauth", "quit": "exit", "keys": "providers",
            "quota": "providers", "dns_history": "pdns", "cs": "censys"}


def _entry_lines(cmd: str, desc: list[str]) -> list[str]:
    pad = " " * (4 + CMD_WIDTH)
    if len(cmd) >= CMD_WIDTH:
        return [f"    {cmd}"] + [pad + d for d in desc]
    return [f"    {cmd:<{CMD_WIDTH}}{desc[0] if desc else ''}"] + [pad + d for d in desc[1:]]


def _matches(cmd: str, topic: str) -> bool:
    first = cmd.split()[0].lower()
    return topic == first or topic in {p.lower() for p in first.split("|")} or (
        topic == "<hash>" and cmd.startswith("<hash>")) or (topic == "file" and "file <hash>" in cmd)


def render(arg: str = "", heading: Callable[[str], str] = lambda s: s) -> list[str]:
    """Help lines: arg '' = core, 'advanced' / 'all' = more, anything else = that command."""
    topic = arg.strip().lower()
    if topic in ("", "core", "basic"):
        tiers, title = {CORE}, ""
    elif topic in ("advanced", "adv", "more", "pivots"):
        tiers, title = {ADVANCED}, "Advanced: pivots and investigation tools (also MCP tools for Claude)"
    elif topic == "all":
        tiers, title = {CORE, ADVANCED}, ""
    else:
        topic = _ALIASES.get(topic, topic)
        out: list[str] = []
        for name, _note, entries in SECTIONS:
            hits = [e for e in entries if _matches(e[1], topic)]
            if hits:
                out += ["", f"  {heading(name)}"] + [line for _t, cmd, desc in hits for line in _entry_lines(cmd, desc)]
        if not out:
            return ["", f"  no help for '{arg.strip()}': type 'help' (core commands) or 'help advanced'", ""]
        return out + [""]
    out = [""]
    if title:
        out += [f"  {heading(title)}", ""]
    for name, note, entries in SECTIONS:
        shown = [e for e in entries if e[0] in tiers]
        if not shown:
            continue
        out.append(f"  {heading(name)}" + (f"  {note}" if note else ""))
        for _tier, cmd, desc in shown:
            out += _entry_lines(cmd, desc)
        out.append("")
    if tiers == {CORE}:
        n = sum(1 for _n, _x, entries in SECTIONS for e in entries if e[0] == ADVANCED)
        out += [f"  {heading('More')}",
                f"    {'help advanced':<{CMD_WIDTH}}{n} more pivots and investigation tools (Shodan / Censys",
                " " * (4 + CMD_WIDTH) + "search, fingerprints, urlscan, Wayback versions, VirusTotal search,",
                " " * (4 + CMD_WIDTH) + "co-movement, registration batches, ...): mostly used by Claude via MCP",
                f"    {'help <command>':<{CMD_WIDTH}}one command, e.g. help pdns",
                f"    {'help all':<{CMD_WIDTH}}everything", ""]
    return out
