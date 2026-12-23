"""Console commands: exit, help, version, update, clear, mcp setup, banner, status, json output.

Mixed into console.ConsoleSession; handlers take (raw, parts, cmd) and return None
(not this command), _HANDLED or _Exit(code)."""

from __future__ import annotations

import os
import sys
from typing import Any

from stealthops._version import __version__
from stealthops.console_parse import _Exit, _HANDLED
from stealthops.console_ui import render_console_banner, render_status_lines
from stealthops.formatter import _c


class SessionCommandsMixin:
    def _cmd_exit(self, raw: str, parts: list[str], cmd: str) -> Any:
        self.shutdown_web()
        return _Exit(0)

    def _cmd_help(self, raw: str, parts: list[str], cmd: str) -> Any:
        def _h(text: str) -> str:
            return _c(self.use_color, text, "1;96")
        print("")
        print(f"  {_h('Query')}")
        print("    <target>                       run lookup (IP, domain, ASN, or URL)")
        print("                                   defanged indicators accepted (e.g. 8.8[.]8.8, example[.]com)")
        print("    last [clear]                   show or clear last successful target")
        print("    reload                         re-run last query bypassing 6h cache")
        print("    full                           re-display last result with all truncation removed")
        print("")
        print(f"  {_h('Enrichment')}")
        print("    enrich <all|off|provider,...>  set persistent enrichment mode")
        print("    all [target]                   run all providers now (uses last target if omitted)")
        print("                                   on-demand providers (vl = Validin) are skipped; name them directly")
        print("    <provider> [target]            run single provider (uses last target if omitted)")
        print("    providers                      provider status, keys, aliases, and session usage")
        print("    m365 [domain]                  Microsoft 365 tenant + Google Workspace check (free, no key)")
        print("    vtrel [target] [rel ...]       VirusTotal relationships (files <-> domains/IPs; hash pivots)")
        print("    vtfile <hash> [behaviour|full] VirusTotal file report; behaviour = sandbox activity + RAT config,")
        print("                                   full = also every per-sandbox report")
        print("    vtdl <hash>                    Download a sample from VirusTotal to the evidence store (asks first)")
        print("")
        print(f"  {_h('Pivots')}  (passive, third-party only; budgets apply)")
        print("    reverse <ns|mx|cname|whois> <v>  domains sharing a nameserver / MX / CNAME target / registrant;")
        print("                                     two values = intersection; since= first= YYYY-MM-DD")
        print("    record <txt|ns|mx|cname> <v>   domains whose record has this exact value (quote TXT)")
        print("    ct [domain] [expired]          certificate transparency (crt.sh): names + issuers")
        print("    mailauth [domain] [dkim=s1,s2] DMARC / SPF / TLS-RPT / MTA-STS / BIMI as leads, DKIM keys, DNSSEC")
        print("    shodan history [ip]            per-port history (free)")
        print("    shodan search|count <query>    Shodan search (count is free; a page may cost a credit)")
        print("    shodan scan <ip|domain> [wait] ask Shodan to scan now (asks first; 1 scan credit per IP;")
        print("                                     Shodan contacts the target; results become public)")
        print("    shodan scan status <id>        scan progress, and the services found once DONE (free)")
        print("    censys history [ip] [days=90]  Censys timeline: port spans, names that resolved here")
        print("                                     (1 credit per 100 events; pages=N caps it, default 6)")
        print("    censys search <query>          Censys hosts / web properties / certs (1 credit a page)")
        print("    censys count <query> [by=f]    total, or value counts by a field (1 credit)")
        print("    fp <kind> <value> [count]      Shodan hosts sharing a fingerprint (favicon, html, title,")
        print("                                     headers, dom, jarm, cert, serial); file=<sha256> hashes a")
        print("                                     saved evidence file; count is free, a page may cost a credit")
        print("    urlscan search <query>         search existing urlscan.io scans (never submits)")
        print("    urlscan result <uuid>          stored scan: page, scripts, trackers, decoded payloads")
        print("    wb versions <url> [all|day]    archived versions of one URL (Wayback, archive.org only):")
        print("                                     content changes by digest; from= to= YYYYMMDD, n=N")
        print("    wb snap <url> <ts> [vs=<ts>]   one archived capture -> evidence store (+ text diff vs")
        print("                                     another capture); body shows the text")
        print("    otx pulse <id> [type=..] [n=N] one OTX pulse: description, references, indicators")
        print("                                     (co-listed = a lead, not a link); type=domain,ip")
        print("    spur tag <TAG>                 Spur's profile of a VPN / proxy service (PROTON_VPN, NEXUS_PROXY)")
        print("    vtsweep <target> [rel] [force] VirusTotal relationship items new since the last sweep")
        print("                                     (default itw_urls)")
        print("    batches <d1,d2..> [known=..]   domains registered together (NS pair, registrar, dates)")
        print("    comove <n1,n2..> [controls=..] names that moved to one new IP together (window=6 hours,")
        print("                                     min=2 shared moves per linked pair); comove job=<id> min=3 re-groups")
        print("    pdns [name] [scope=..]         passive DNS history: scope=name|subdomains|both, types=NS,MX")
        print("    vts <query> | vts <kind> <v>   VirusTotal Intelligence search (behaviour:, content:, ...)")
        print("    job <id>                       progress / results of a sweep or batch job still running")
        print("    whois history <domain>         dated WHOIS snapshots (VirusTotal): registrar at creation,")
        print("                                     transfers, re-registration, privacy; pages=N for older, all")
        print("                                     ns=<suffix> = registrar while on those name servers")
        print("    more                           next page of the last pivot or case result")
        print("    baseline <pattern> [asn=N]     how often a name shows up on random IPs")
        print("                                     (DNSDB; n=20 default)")
        print("")
        print(f"  {_h('Malware')}  (file hashes and samples; third-party only)")
        print("    <hash> / file <hash>           every malware source with a key side by side")
        print("                                     (VirusTotal, MalwareBazaar, Hybrid Analysis, Triage)")
        print("    mb <hash>                      MalwareBazaar report (family, signer, YARA, vendors) + YARAify")
        print("    ha <hash>                      Hybrid Analysis sandbox report (hosts, dropped files, ATT&CK)")
        print("    tg <hash>                      Triage (tria.ge) sandbox report, extracted config (C2, botnet)")
        print("    samples [domain|ip|url]        malware that contacted / was served from it")
        print("                                     (VirusTotal, HA, Triage, ThreatFox, URLhaus)")
        print("    similar <kind> <value>         sibling samples: imphash, tlsh, dhash_icon, signer, serial,")
        print("                                     yara, family, similar_to, ...")
        print("")
        print(f"  {_h('Case')}  (local case store: entities from every result while a case is open)")
        print("    case open <name> [description] open or resume a case (prompt shows it)")
        print("    case close | case list         stop recording / list cases")
        print("    case [show] [tier=..] [type=..]")
        print("                                   entities with tiers (pivot, detect, review, context)")
        print("    case tag <value> <tier> [note] set an entity's tier (your tier is kept)")
        print("    case add <value ...> [tier=..] add indicators by hand")
        print("    export [csv|stix] [tier=..] [raw]")
        print("                                   write the case to a file (defanged unless raw;")
        print("                                     stix = STIX 2.1 for MISP / OpenCTI)")
        print("")
        print(f"  {_h('Keys')}")
        print("    set-key [provider key]         add or update API key (no args = wizard)")
        print("    delete-key <provider>          remove a key")
        print("")
        print(f"  {_h('Output')}")
        print("    json <on|off>                  toggle JSON output")
        print("    headers <on|off>               toggle HTTP header inspection (contacts the target)")
        print("    headers [target]               show headers for last/given target (background via Tor)")
        print("    report [target] [path]         save PDF report (default: ~/Downloads)")
        print("    bulk [target,target,...]       triage indicators to CSV — inline list, file path, or paste mode")
        print("")
        print(f"  {_h('Routing')}")
        print("    mode <public|stealth|strict>   switch routing mode:")
        print("                                     public  - everything direct (DNS via DoH)")
        print("                                     stealth - target contact (headers) via Tor; rest direct [default]")
        print("                                     strict  - target, DNS, RDAP and lookups via Tor; slower")
        print("    block <on|off>                 when Tor is down: on = Tor-routed steps fail; off = strict-mode")
        print("                                     DNS/RDAP/tenant go direct with a warning. 'mode strict' turns it")
        print("                                     on (leaving strict restores it); header fetches never go direct")
        print("    passive <on|off>               third-party sources only: skip live DNS, PTR, headers and")
        print("                                     providers that query the target's nameservers (MXToolbox)")
        print("    tor install|status             Tor runtime management")
        print("    tor new                        new Tor circuits (normally a new exit) for this console only")
        print("    tor new all                    NEWNYM: new circuits for every program using this Tor")
        print("")
        print(f"  {_h('Session')}")
        print("    web [host] [port]              start web server in background")
        print("    mcp [setup|test|remove]        MCP server for Claude: registration + flags; setup asks about")
        print("                                     active tools/downloads/mode, test = start-up self-test")
        print("    status  (or Enter)             routing, Tor (proxy + exit IP), provider readiness")
        print("    clear  (or Ctrl-L)             clear the screen")
        print("    version / update               utility commands")
        print("    exit                           quit")
        print("")
        return _HANDLED

    def _cmd_version(self, raw: str, parts: list[str], cmd: str) -> Any:
        print(f"StealthOps {__version__}")
        print("")
        return _HANDLED

    def _cmd_update(self, raw: str, parts: list[str], cmd: str) -> Any:
        from stealthops.updater import do_update
        try:
            new_tag = do_update(self.use_color)
            if new_tag:
                try:
                    ans = input(f"  Restart now to use {new_tag}? [y/N] ").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    ans = ""
                if ans == "y":
                    from stealthops.updater import restart
                    self.shutdown_web()
                    sys.stdout.flush()
                    return _Exit(restart())
        except KeyboardInterrupt:
            self._print_interrupted()
        return _HANDLED

    def _cmd_clear(self, raw: str, parts: list[str], cmd: str) -> Any:
        os.system("cls" if os.name == "nt" else "clear")
        print("")
        return _HANDLED

    def _cmd_mcp(self, raw: str, parts: list[str], cmd: str) -> Any:
        from stealthops import mcp_setup
        mcp_setup.console_command(parts)
        print("")
        return _HANDLED

    def _cmd_banner(self, raw: str, parts: list[str], cmd: str) -> Any:
        print(render_console_banner(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        return _HANDLED

    def _cmd_status(self, raw: str, parts: list[str], cmd: str) -> Any:
        print(render_status_lines(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        return _HANDLED

    def _cmd_json(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) != 2 or parts[1].lower() not in {"on", "off"}:
            print("usage: json <on|off>")
            print("")
            return _HANDLED
        self.emit_json = parts[1].lower() == "on"
        print(render_status_lines(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        return _HANDLED
