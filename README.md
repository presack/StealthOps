# StealthOps

Privacy-hardened OSINT and infrastructure research. DNS, WHOIS/RDAP, MX, HTTP headers, Microsoft 365 / Google Workspace tenant discovery, cloud hosting attribution and 24 threat-intel providers, plus pivots (reverse NS/MX/WHOIS, TXT tokens, certificate transparency, Shodan, urlscan), a local case store, and an MCP server for AI assistants. Tor is used exactly where it hides you from the target.

![Web dashboard](assets/screenshot-web-result.png)

**What you get**

- **One lookup, everything free first:** DNS (always DNS-over-HTTPS), RDAP/WHOIS, network WHOIS, cloud tenant, Tranco popularity, and a **Context** section that warns when a result means less than it seems (popular site, CDN or shared hosting, known noise, wildcard DNS, benign scanners).
- **Enrichment on demand** from 25 providers, with shared per-provider budgets so a loop or a bulk run can't burn a free tier.
- **Pivots** from what you found to what else the actor runs: domains on the same nameservers or MX, the same verification token, certificate names, Shodan history and searches, stored urlscan scans.
- **Cases:** open a case and every result's indicators are collected with tiers (pivot, detect, review, context); export to JSON/CSV, defanged.
- **Privacy by default:** only the step that contacts the target goes through Tor (stealth mode); **passive-only** keeps every request off infrastructure the target controls; keys never appear in output.
- **Four ways in:** interactive console (primary), single-shot CLI and bulk CSV, web dashboard, and an MCP server.

---

## Install

**Windows** (PowerShell — no admin required):

```powershell
irm https://github.com/presack/StealthOps/releases/latest/download/install.ps1 | iex
```

Installs to `%LOCALAPPDATA%\Programs\StealthOps\`, adds to PATH, and configures the Linux binary in every WSL2 distro automatically. Windows and WSL2 share the same API key store, and inside WSL the Linux binary also reads API keys set as Windows user environment variables (`STEALTHOPS_WINDOWS_KEYS=off` turns that off).

**Linux** (x86_64):

```bash
curl -fsSL https://github.com/presack/StealthOps/releases/latest/download/install.sh | bash
```

Installs to `~/.local/bin/`, SHA256-verified.

After installing, open a new terminal and run:

```
stealthops --console
```

To configure API keys for enrichment providers:

```
stealthops --configure-keys
```

---

## Investigate with Claude Code

The quickest way to put StealthOps to work is one folder per investigation, with a `CLAUDE.md` that teaches [Claude Code](https://claude.com/claude-code) how to use it: the setup check, which API keys matter and how to get them, every tool and when it costs credits, pivot techniques, attribution language, and the rule that nothing touches the target except through Tor and only after you approve it.

```
stealthops new-case MyCase      # writes MyCase/CLAUDE.md + notes/ data/ scripts/ reports/
cd MyCase
claude
> I want to investigate example.com
```

On the first run Claude checks that the StealthOps MCP server is connected (if not, it offers `claude mcp add -s user stealthops -- stealthops mcp --allow-active`, or use the console's `mcp setup`), reports the version, Tor status and which provider keys are set, and tells you once which missing keys would help most and where to get them. Start with the free ones: **VirusTotal** (detections, relations, historical WHOIS), **urlscan.io** (past page scans, page hashes, trackers) and **abuse.ch** (ThreatFox, URLhaus, MalwareBazaar). Much still works with no key at all: DNS, RDAP, certificate transparency, RIPEstat, Spamhaus DROP, PeeringDB, Wayback, Mnemonic passive DNS, Tor relay checks, tenant discovery and cloud hosting attribution.

**Keys never go into the chat.** Set them yourself in a terminal with `stealthops --configure-keys` or `stealthops --set-key <provider> <key>`; the MCP server picks them up on the next call, no restart needed.

`new-case` writes the template that ships with your installed version, so it matches the tools you have; it never replaces an existing `CLAUDE.md` unless you pass `--force` (`--name` sets the case name, `--print` just prints the template). The same file is attached to every [release](https://github.com/presack/StealthOps/releases/latest) and lives in the repo at [`stealthops/resources/investigation/CLAUDE.md`](stealthops/resources/investigation/CLAUDE.md):

```powershell
irm https://github.com/presack/StealthOps/releases/latest/download/CLAUDE.md -OutFile CLAUDE.md
```

```bash
curl -fsSLO https://github.com/presack/StealthOps/releases/latest/download/CLAUDE.md
```

After `stealthops --update`, run `stealthops new-case <folder> --force` to refresh a case's template (keep your own notes in `notes/`, not in `CLAUDE.md`), and restart Claude so the MCP server reloads.

---

## Interfaces

### Console — interactive mode (primary)

The console is the primary workflow. Type an indicator to look it up; everything else is a short command. It keeps session state (last target, open case, the last pivot for `more`), and a typical investigation goes: look up the target, read the Context section, enrich, pivot, and collect what matters in a case.

![Console mode](assets/screenshot-console.png)

```
stealthops --console
```

The prompt shows the routing mode, color-coded like the banner: `stealthops[stealth]>`, `stealthops[strict+passive]>` with passive-only on, `stealthops[public|my-case]>` with a case open. The banner's "If Tor Fails" line says what happens to Tor-routed steps when Tor is down in the current mode (see `block on|off` below); "Target Contact" says what the target can see right now: live DNS only, live DNS plus a header fetch (`headers on`), or nothing (`passive on`, which also overrides `headers on`).

Key commands:

```
# Query
8.8.8.8                       look up a target (any IP, domain, or URL)
                              defanged indicators accepted: 8.8[.]8.8, example[.]com
last / reload / full          recall / re-fetch (bypass cache) / expand last result
m365 example.com              Microsoft 365 tenant + Google Workspace check only
                              (also accepts an email address or URL)
vtrel [target] [rel ...]      VirusTotal relationships: files <-> domains/IPs, hash pivots
<hash> / file <hash>           every malware source with a key side by side: VirusTotal, MalwareBazaar + YARAify, Hybrid Analysis, Triage
samples [domain|ip|url]        malware samples that contacted / were served from it (VT, Hybrid Analysis, Triage, ThreatFox, URLhaus)
similar <kind> <value>         sibling samples by imphash, dhash_icon, signer, serial, yara, similar_to, family ...
vtsweep <target> [rel] [force] VirusTotal relationship items new since the last sweep (default itw_urls)
vts <query> | vts <kind> <v>   VirusTotal Intelligence search (behaviour:, content:, behaviour_network:, imphash:); `more` pages
batches <d1,d2..> [known=..]   which domains were registered together (NS pair, registrar, dates)
job <id>                       progress / results of a sweep or batch job still running
vtfile <hash> [behaviour|full] VirusTotal file report (also `vt <hash>`); behaviour = sandbox activity + remote-access config, full = per-sandbox reports too
vtdl <hash>                   download a sample from VirusTotal to the evidence folder
                              (asks first; needs a key with download privileges)

# Pivots (passive, third-party only; provider budgets apply)
reverse ns <ns1> [ns2]        domains on a nameserver (two = intersection); also mx, whois
                              options: since=YYYY-MM-DD, first=YYYY-MM-DD (first delegated after)
record txt "<value>"          domains publishing an exact TXT value (verification tokens); ns, mx
ct [domain] [expired]         certificate transparency (crt.sh): names, issuers, co-certificate names
shodan history <ip>           per-port history with pivot queries (free)
shodan count|search <query>   Shodan search (count is free; a page can cost a query credit)
shodan scan <ip|domain> [wait] ask Shodan to scan now: shows IPs, cost and credits, asks [y/N];
                              1 scan credit per IP; Shodan contacts the target, results become public;
                              wait = notice when done (the prompt never blocks); cdn = scan CDN edges too
shodan scan status <id>       scan progress, then the services found (ports, products, titles, CVEs)
censys history <ip>           Censys timeline: per-port spans, names that resolved to the IP, changes
                              options: days=N (default 90), pages=N (default 6; 1 credit per page)
censys search <query>         Censys hosts / web properties / certificates (CenQL; 1 credit a page)
censys count <query> [by=f]   total, or value counts by a field such as host.services.port (1 credit)
fp <kind> <value> [count]     hosts sharing a fingerprint: favicon, html, title, headers, dom, jarm,
                              cert, serial; fp favicon file=<sha256> hashes a saved evidence file
urlscan search <query>        search existing urlscan.io scans (never submits a scan)
urlscan result <uuid>         a stored scan: page, scripts, trackers, statically decoded payloads
otx pulse <id> [type=domain,ip] one OTX pulse: description, references, its indicators (n=N; more)
whois history <domain>        dated WHOIS snapshots (VirusTotal): registrar at creation, transfers,
                              re-registration, privacy service; pages=N for older, all = every contact
wb versions <url> [all|day]   archived versions of one URL (Wayback): content changes by digest;
                              from=YYYYMMDD to=YYYYMMDD n=N; archive.org only, never the site
wb snap <url> <ts> [vs=<ts>]  one archived capture -> evidence store, plus a text diff against
                              another capture; body shows the text
more                          next page of the last pivot or case result
baseline <pattern> [asn=N]    how often a name appears on random IPs (DNSDB): is it rare?

# Case (local case store)
case open <name> [notes]      open/resume a case; the prompt shows it and every result
                              (lookups, enrichment, pivots) adds its entities
case [show] [tier=..]         entities with tiers: pivot, detect, review, context
case tag <value> <tier> [note]  set a tier (your choice is kept)
case add <value ...>          add indicators by hand
case list / case close
export [csv] [tier=..] [raw]  write the case to a file (defanged unless raw)

# Enrichment
enrich all                    persistent mode: run all providers on every query
all                           run all providers now on the last target
vt / shodan / cs / ab ...     run a single provider (uses last target if omitted)
providers                     provider status, keys, aliases, and session usage

# Bulk triage
bulk 8.8.8.8, example.com    inline list (comma or space separated)
bulk /path/to/file.txt        read from file (one per line)
bulk                          paste mode — type indicators, blank line to submit

# Keys
set-key                       interactive API key setup wizard
set-key virustotal <key>      set a key directly

# Routing
mode stealth                  target contact (headers) via Tor, rest direct (default)
mode strict                   target, DNS, RDAP and lookups via Tor (slower)
mode public                   everything direct
headers on                    fetch HTTP headers (contacts the target; via Tor in stealth/strict)
headers                       show headers for the last target (fetched in the background)
passive on                    third-party sources only: no live DNS, PTR or headers (see below)
tor new                       new Tor circuits (normally a new exit) for this console only; prints old -> new exit
tor new all                   Tor NEWNYM: new circuits for every program using this Tor (~10 s between calls)

# Output
json on|off                   raw JSON instead of the report
report [target] [path]        PDF report (default: ~/Downloads)

# Other
help                          grouped command reference
status  (or Enter)            route mode, Tor proxy and exit IP, provider readiness
clear   (or Ctrl-L)           clear the screen (Ctrl-L works in Windows consoles too)
web                           launch web server in background
mcp [setup|test|remove]       MCP server for Claude: registration and flags, guided setup, self-test
```

---

### Cloud tenant discovery and cloud hosting (Microsoft 365, Google Workspace, AWS)

Every domain or URL query includes a **Cloud tenant** section — free, no API key, routed through Tor in strict mode:

- **Microsoft 365 / Entra ID** — tenant ID, organization name, initial `*.onmicrosoft.com` domain (from DKIM), Managed vs Federated sign-in and the federated identity provider host (ADFS, Okta, Ping…), and cloud (Commercial, GCC, GCC High, DoD, China).
- **Google Workspace** — detected from MX and SPF; `google-site-verification` tokens are listed as pivot values.
- **AWS** — from DNS only (AWS has no public endpoint that names an account): the `_amazonses` SES verification token (the same token on several domains means one AWS account), SES sending (SPF) and receiving (MX, with region), Route 53 name servers, and AWS services behind CNAMEs (load balancers, CloudFront, S3, API Gateway, Amplify, Elastic Beanstalk, App Runner, Cognito, Lambda URLs, EC2 names), with the region where the name carries it.
- **Verification tokens** — every service verification TXT value (Meta, Apple, Atlassian, DocuSign, Adobe, Zoom, Stripe, ...): the same value on another domain means the same account at that service (`record search` finds them).

Every query with an IP (an IP target, or a domain's addresses) also gets a **Cloud hosting** line: which cloud or CDN range holds the IP, with service and region (for example `AWS EC2 eu-west-1`, `AWS CloudFront [CDN]`, `Azure Storage eastus`, `Azure AzureFrontDoor.Frontend [CDN]`, `Google Cloud`, `Oracle Cloud OCI us-phoenix-1`, `Cloudflare`, `Fastly`). The ranges come from the providers' own published lists, downloaded once a day in the background into the key folder and matched locally. Clouds and hosters without a published list (Tencent, Alibaba, Huawei, DigitalOcean, Vultr, Linode, Hetzner, OVH, Contabo, Scaleway, Yandex Cloud and about 20 more) are matched by the AS that announces the prefix (RIPEstat, same daily download), with a GeoLite country and city as region; those lines say `[by AS number]`, because an AS can announce space it leases to others. The same table marks Akamai, Imperva and CDN77 as `[CDN]` and website platforms (WordPress.com / VIP, Squarespace, Wix, GitHub Pages, GoDaddy, Bluehost) as `[shared platform]`: names co-hosted there are unrelated sites. A published list always wins over an AS match. Azure's weekly Service Tags file is found by its date (the newest Monday that exists); the most specific service tag is shown, none when only the generic AzureCloud range matches. Cloud IPs are re-used by successive customers, so weigh names seen on them by date.

**Reference lists.** The cloud ranges and the other lists matched locally (Tor exits and relays, abuse.ch SSL Blacklist and Feodo Tracker, Spamhaus DROP) are kept in the `feeds` folder next to your keys. The console, the web dashboard and the MCP server load and refresh them in the background at launch, so lookups use them without waiting; a lookup that needs a list before its first download finishes waits for that download. They are fetched directly from their publishers, which shows that StealthOps runs but never what you look up. `STEALTHOPS_FEEDS_WARMUP=off` turns the launch download off (lists then load on first use).

It is not gated on M365-looking DNS, so tenants behind third-party mail gateways (Proofpoint, Mimecast) are still found. Consumer domains (gmail.com, outlook.com) are labeled as consumer accounts, not organization tenants. Subdomains fall back to the parent domain's tenant.

```
=== CLOUD TENANT ===  [source: login.microsoftonline.com + DNS]
Microsoft 365 / Entra: tenant found
  Tenant ID: 3f2a9c41-7b6e-4d1a-9e85-0c4b2d7f1a63
  Org Name: Example Corp
  Initial Domain: examplecorp.onmicrosoft.com
  Auth: Federated -> sso.example.com
  Cloud: Commercial | region NA
```

---

### CLI — single-shot queries

```
stealthops 8.8.8.8
stealthops example.com --enrich all
stealthops example.com --headers          # headers fetched via Tor (default stealth mode)
stealthops example.com --mode strict
stealthops example.com --passive-only --enrich all   # third-party sources only
stealthops 8.8.8.8 --enrich vt,shodan --json
stealthops 8.8.8.8 --enrich all --no-cache          # skip the 6h result cache
stealthops --bulk iocs.txt --enrich vt,ab --out triage.csv
stealthops --web
stealthops --providers
stealthops --update
```

![CLI output](assets/screenshot-cli.png)

---

### Web dashboard

```
stealthops --web
```

Opens at `http://127.0.0.1:5000`. Enrichment defaults to **All applicable providers** (every provider with a key that supports the indicator: IP, domain, URL or ASN); untick it to choose providers. The free providers (crt.sh, ipinfo, PeeringDB, RIPEstat, Spamhaus, Tor relays, Wayback) run on every query either way. ASN queries show the RDAP autnum record; an MD5 / SHA-1 / SHA-256 file hash shows every malware source with a key side by side (as `file_lookup` in the console), with the full report under a fold (personal and training modes: SERVER_MODE users have their own keys, so hashes are refused there); a failed header fetch has a **Retry** link; provider report pages (urlscan results, VirusTotal, crt.sh certificates, ...) are links, while URLs that are themselves indicators are never made clickable. Switch between Public / Stealth / Strict routing, tick **Passive only** to keep every request off target-controlled infrastructure, and download PDF reports — all from the browser. Results show the same Context panel as the console. Includes a Settings page (⚙ icon) for managing API keys without touching the command line, and a Bulk page for triage CSV export.

![Web dashboard home](assets/screenshot-web.png)

---

### Bulk triage

Submit a list of mixed indicators (IPs, domains, ASNs) and get a single CSV spreadsheet covering all of them — useful for quickly triaging a set of IOCs before deciding which ones warrant deeper investigation.

**Console:**

```
bulk 8.8.8.8, 1.1.1.1, example.com   inline list (comma or space separated)
bulk indicators.txt                   read from file (one indicator per line)
bulk                                  paste mode — type indicators, blank line to submit
```

The CSV is saved to `~/Downloads/stealthops-bulk-YYYYMMDD-HHMMSS.csv`. The session's active enrichment selection is used (e.g. `enrich all` or a specific provider list).

**CLI:** `stealthops --bulk iocs.txt [--enrich PROVIDERS] [--out file.csv] [--json]` reads one indicator per line (commas and spaces also separate, `#` starts a comment, defanged values are accepted, `-` reads stdin). Results share the cache with the console and web UI.

**Web UI:** navigate to `/bulk`, paste indicators into the text box, select providers (VT + AbuseIPDB + GreyNoise + OTX pre-checked), and submit. A progress bar tracks completion; click Download CSV when done.

**Triage columns** (27 total — blank where not applicable to the indicator type):

| Group | Columns |
|---|---|
| Core | Target, Type, PTR/Hostname, Resolved IPs, ASN, Organization, Country, CIDR, City |
| Domain | Registrar, Created, Expires, Domain Status, Nameservers, MX Hosts, M365 Tenant, M365 Auth |
| Threat intel | VT Malicious, VT Reputation, AbuseIPDB Score, AbuseIPDB Risk, AbuseIPDB Categories, GreyNoise, Shodan, OTX Pulses, IPv4 Prefixes |
| | Notes |

---

## Enrichment providers

25 providers. Run `stealthops --configure-keys` to enter keys interactively, or use `set-key` in console mode.

| Provider | Alias | Targets | Key required |
|---|---|---|---|
| VirusTotal | `vt` | IP · Domain · URL | Yes |
| ViewDNS | `vd` | IP · Domain · URL | Yes (its live DNS lookups are skipped in passive-only runs) |
| MXToolbox | `mx` | IP · Domain · URL | Yes (*resolver* class: live checks against the target's nameservers) |
| DNSDB | `ddb` | IP · Domain · URL | Yes (APIv2; domain lookups include subdomains + their IP history) |
| urlscan.io | `us` | IP · Domain · URL | Yes |
| AlienVault OTX | `otx` | IP · Domain | Yes |
| Shodan | `sh` | IP · ASN · Domain | Yes (a domain lookup spends 1 search credit) |
| Censys | `cs` | IP · Domain · URL · ASN | Yes (Platform token + organization ID; most calls cost 1 org credit, a domain lookup 3) |
| GreyNoise | `gn` | IP · ASN | Yes |
| Spur | `sr` | IP | Yes |
| AbuseIPDB | `ab` | IP | Yes |
| ipinfo.io | `ii` | IP | No (free tier) |
| DNSDumpster | `dd` | Domain · URL | Yes |
| SecurityTrails | `st` | Domain · URL | Yes |
| Spamhaus DROP | `sp` | IP · ASN | No (free; DROP netblocks for IPs, ASN-DROP for AS numbers) |
| RIPEstat | `rs` | IP · ASN | No (free; for IPs: registration, route objects, origin-AS history, RIR transfers, RPKI status, RIPE object history, GeoLite country, possible-leased-space flag; for ASNs: upstream/downstream neighbours and transfers) |
| PeeringDB | `pdb` | ASN | No (free; network type, exchanges, data centres, organisation; optional `PEERINGDB_API_KEY` lifts the anonymous rate limit) |
| abuse.ch (ThreatFox, URLhaus, Feodo) | `ach` | IP · Domain · URL | Yes (free key: `ABUSECH_API_KEY`) |
| Triage (tria.ge) | `tg` | IP · Domain · URL | Yes (free researcher key: `TRIAGE_API_KEY`; sandbox samples that contacted the domain or IP. `tg <hash>` / `triage_file`: the sample's report with the extracted malware config: C2 servers, botnet and campaign ids) |
| Hybrid Analysis | `ha` | IP · Domain · URL | Yes (free key: `HYBRIDANALYSIS_API_KEY`; sandbox samples that contacted the domain or IP. `ha <hash>` / `ha_file`: the sample's report) |
| Mnemonic passive DNS | `mn` | IP · Domain · URL | No (free, small anonymous quota; runs in "all" only when DNSDB has no key, and is the `dns_history` fallback; optional `MNEMONIC_API_KEY`) |
| Tor relays | `tr` | IP | No (free; Tor exit list + relays of the last week from Onionoo, matched locally; relay details on a match) |
| Wayback Machine | `wb` / `ar` | Domain | No (free) |
| crt.sh (certificate transparency) | `crt` | Domain · URL | No (free; slow, sometimes overloaded: errors are never cached) |
| Validin | `vl` | IP · Domain | Yes — on-demand only, personal mode only |

Keys are stored in `%LOCALAPPDATA%\StealthOps\keys.env` (Windows) or `~/.config/stealthops/keys.env` (Linux). Environment variables take precedence at startup; the MCP server and library re-read `keys.env` on every call (it wins over the environment there), and on Windows they also pick up a user-level variable changed while they run, or one the process never inherited (started from a session older than the key). Several keys for one provider go comma-separated (`SHODAN_API_KEY=<key1>,<key2>`): the next key is tried when one is refused or rate-limited, and for Shodan the key with the most query credits goes first. The MCP `list_providers` tool shows how many keys each provider has, where they came from, and each Shodan key's plan and credits by index (never the keys). Keys are redacted from all output, including provider error messages, which can otherwise contain the request URL with the key in it.

**Censys** needs a Platform personal access token (`CENSYS_API_KEY`) and, for anything beyond a host lookup, your organization ID: `set-key censys_org <uuid>` (console), `stealthops --set-key censys_org <uuid>`, the setup wizard or the web settings page, or the `CENSYS_ORGANIZATION_ID` environment variable. Without it Censys treats a paid token as a free account (no domain lookups, search or history). With it, IP lookups list software, page titles, certificates, the hostnames currently resolving to the IP and version-matched CVEs (CISA KEV first); domain lookups count and sample web properties, certificates and hosts carrying the name; `censys history <ip>` and `censys search|count` cover the rest. Search covers the current index only (Censys ignores a point-in-time `at_time` on search); to see what an IP served in the past, use `censys history`. Host hits list the matched services with title, body hash, script/stylesheet asset URLs and the SHA256 of each loaded resource and the SSH host key; the MCP tool and library take `fields=[...]` and return those CenQL fields with every hit (`fields: {path: [values]}`, values inside a service tagged with its port). The org's credit balance caps the Censys budget (`censys_credits()` in the library).

`stealthops --providers` shows each provider's **traffic class**: `passive` (only the provider sees the lookup) or `resolver` (the provider resolves the name live, so the target's nameservers are queried).

### Budgets and caching

Free tiers are small, so every provider call counts against a shared budget (one ledger for the console, CLI, web, bulk, MCP and library use). Defaults: Validin 10/day and 50/month, SecurityTrails 50/month, VirusTotal downloads 20/day. Shodan search credits follow your account: the monthly limit is what Shodan reports as left (plan check cached for an hour), 100/month when that can't be read; `STEALTHOPS_BUDGET_SHODAN_SEARCH=month=<n>` overrides it. Shodan scan credits (on-demand scans, one per IP) work the same way: budget `shodan_scan`, 20/month until the account's balance is known, `STEALTHOPS_BUDGET_SHODAN_SCAN=month=<n>` overrides it; `providers` shows each key's plan, query credits and scan credits. VirusTotal follows your keys' own quota: StealthOps reads each key's daily and monthly quota from VirusTotal (a free call, re-read every 10 minutes), sets the budget to what the keys have left, applies 4/minute per key only to public-API keys, and tries the key with the most quota left first, so a used-up key is skipped instead of costing a refused request; `providers` shows each key (500/day and 4/minute when the quota can't be read; `STEALTHOPS_BUDGET_VIRUSTOTAL` overrides it). A per-minute limit makes StealthOps wait briefly; a daily or monthly one returns `budget_exhausted` with the reset time. `providers` shows usage.

```
STEALTHOPS_BUDGET_VIRUSTOTAL=day=20000,minute=500    # override the quota read from VirusTotal
STEALTHOPS_BUDGET_VALIDIN=off                        # no limit for one provider
STEALTHOPS_BUDGETS=off                               # count only, never block
```

Results are cached for 6 hours and cost nothing on repeat. The cache and the budget ledger are one file for every interface, whatever the working directory: `cache.db` next to `keys.env` (set `CACHE_PATH` to use another file; an old `cache/stealthops.db` in the working directory is no longer used, and its budget counters are carried over the first time); the per-provider cache (every interface, the console included) never stores a budget or rate-limit error. In the console, a cached lookup shows enrichment for the current `enrich` setting, and `all` or a single-provider command always asks the provider again. `reload` (console), `--no-cache` (CLI) or Refresh (web) re-queries. In SERVER_MODE, users with their own keys are counted but not blocked.

---

## Routing modes (Tor)

Tor only adds privacy where it hides you from someone who would otherwise see your IP. StealthOps routes each kind of traffic based on **who can see it**:

| Traffic | Who sees your IP | `public` | `stealth` (default) | `strict` |
|---|---|---|---|---|
| HTTP headers (`--headers` / `headers on`) | **The target's own server** | direct | **Tor** | **Tor** |
| DNS lookups | Cloudflare's resolver — never the target's nameservers | DoH direct | DoH direct | DoH via Tor |
| RDAP / WHOIS | Registries and RIRs (ARIN, RIPE, Verisign…) | direct | direct | Tor (RDAP only) |
| Cloud tenant (Microsoft), Tranco rank | Microsoft, Tranco | direct | direct | Tor |
| Enrichment APIs | The provider — your API key identifies you anyway | direct | direct | direct |

- **DNS is always DNS-over-HTTPS**, so your local network and ISP never see plaintext lookups. Plain DNS is used only as a flagged fallback if DoH is unreachable.
- **`stealth`** keeps queries fast (a full lookup takes about 2 seconds) and only sends target contact through Tor. In the console, Tor-routed headers are fetched **in the background**: the report prints immediately and a notice appears when headers are ready (`headers` to view). The web dashboard fills the headers panel in automatically.
- **`strict`** routes everything that can go through Tor (about 4 seconds per lookup). Port-43 WHOIS can't be proxied, so strict mode uses RDAP only. RDAP is queried at the registry itself (via the IANA bootstrap file) because the `rdap.org` redirector often blocks Tor exits.
- **Tor starts in the background.** The console opens at once in every mode: it downloads (first run) or starts Tor on a background thread, shows the progress in the banner, and prints a notice when Tor is ready. The web dashboard starts an installed Tor in the background but never downloads it. Single-shot CLI runs start Tor only when that run uses it. A Tor that StealthOps launches exits when StealthOps exits.
- **Tor unavailable?** Header fetches (target contact) are never sent direct: if Tor is down the request isn't made. In strict mode the other Tor-routed steps (DNS, RDAP, tenant, Tranco) fail too: strict means nothing goes direct. To let them fall back to direct with a warning (`non-tor fallback used`), use `--no-block-non-tor` or `block off` in the console (leaving strict restores your setting).
- Many sites challenge or block Tor exits; when headers look like a challenge page the report flags it. Some block only some exits: before calling a target down, retry on another exit (`tor new` in the console, `new_circuit: true` on `active_fetch` / `asset_hash`).
- **Each StealthOps process has its own Tor circuits.** Requests carry a random SOCKS username, and Tor keeps different usernames on different circuits (`IsolateSOCKSAuth`, on by default), so the console, the MCP server, CLI runs and the web dashboard don't share exits with each other or with other programs on the same Tor. `tor new` switches this console to new circuits; `tor new all` sends Tor's NEWNYM through the local control port (cookie authentication), which renews circuits for everything using that Tor. Active results report the exit the circuit check saw (`route.exit_ip`, `exit_checked_at`); Tor keeps a circuit for about 10 minutes and may use another one when an exit refuses the target's port, so treat it as the likely exit.

```
stealthops --install-tor                    # install managed Tor runtime
stealthops example.com --headers            # stealth (default): headers via Tor
stealthops example.com --mode strict        # everything possible via Tor
stealthops example.com --mode public        # all direct
stealthops --console                        # then: mode public|stealth|strict
```

`stealth-all` is accepted as an alias for `strict`.

### Passive-only

`--passive-only` (console: `passive on`, web: the **Passive only** checkbox) uses **third-party data sources only**. Nothing reaches the target or its nameservers, not even through Tor:

| Runs | Skipped |
|---|---|
| RDAP / WHOIS, network WHOIS for IP targets, ASN lookups | Live DNS (A/AAAA/NS/TXT/MX…), reverse DNS (PTR) |
| Microsoft tenant ID / org / federation (asks Microsoft, not the target) | HTTP headers |
| Enrichment providers' stored data (VirusTotal, Shodan, DNSDB, urlscan search…) | MXToolbox; ViewDNS live DNS lookups; urlscan scan submission; Shodan on-demand scans (Shodan would contact the target for you) |

Why skip DNS? Even through a public resolver, the target's authoritative nameservers are asked, and the operator of a freshly registered attacker domain may watch those logs. Use DNSDB or Validin history instead. Routing modes still apply to what does run.

Tor discovery order: `TOR_PATH` env var → managed runtime → bundled → system PATH.

---

## Using StealthOps with AI assistants (MCP)

`stealthops mcp` runs StealthOps as a local [MCP](https://modelcontextprotocol.io) server, so Claude Code, Claude Desktop or any other MCP client can use it for infrastructure research. The privacy rules are enforced by the server, not left to the assistant.

**Setup** (the release binaries include everything; from source, `pip install -r requirements.txt` first). The easiest way is the console: `mcp setup` asks whether to allow active tools, sample downloads and Shodan scans and which route mode to use, checks that the server starts (an MCP handshake, no tool calls), then registers it with Claude Code (`claude mcp add`) or Claude Desktop (its config file is backed up first), or prints the config. `mcp` shows what each client has registered and with which flags; `mcp test` re-runs the start-up check; `mcp remove` unregisters. The client starts the server itself, so new flags take effect in the next Claude session. By hand:

```
claude mcp add stealthops -- stealthops mcp                   # passive tools only
claude mcp add stealthops -- stealthops mcp --allow-active    # also tools that contact the target (Tor-only)
claude mcp add stealthops -- stealthops mcp --allow-downloads # also vt_download (malware samples from VirusTotal)
claude mcp add stealthops -- stealthops mcp --allow-scans     # also shodan_scan (Shodan scans the target; scan credits)
```

Project `.mcp.json` (Claude Code) or `claude_desktop_config.json` (Claude Desktop):

```json
{
  "mcpServers": {
    "stealthops": { "command": "stealthops", "args": ["mcp"] }
  }
}
```

On Windows use the full path if `stealthops` isn't on the client's PATH, e.g. `"command": "C:\Users\you\AppData\Local\Programs\StealthOps\stealthops.exe"`. Keys come from the same key store as the console (`set-key`).

**Tools**

| Tool | What it does | Contacts |
|---|---|---|
| `lookup` | Passive enrichment from every configured provider (Validin only when named) | providers only |
| `dns_history` | DNSDB / Validin passive DNS with first/last seen. `scope`: `name` (the exact name: NS/MX/TXT/A history), `subdomains`, or `both`; `rrset_limit` (default 25, up to 10000); `rrtype` (`"NS,MX"`) queries only those types. SOA churn is dropped before the limit applies and counted in `dropped` | providers only |
| `urlscan_search` | Search urlscan.io's index of existing scans (`domain:`, `page.ip:`, `hash:`, `page.title:` ...), paged with a cursor; bare GA4/GTM/Google Ads IDs are rewritten to the `filename:` query that finds sites loading them; never submits a scan | urlscan.io only |
| `rdap_domain` | Registry + registrar RDAP and WHOIS in one normalized schema (ISO dates, emails, privacy-proxy ID); registrable domain from the bundled Public Suffix List, so `name.com.de` / `name.us.com` go to their own registry | registries only (via Tor with `--mode strict`) |
| `list_providers` | Providers, traffic class, key configured yes/no, quota used/remaining | nothing |
| `ns_lookup` | Current NS/MX/TXT via DNS-over-HTTPS **through Tor**; flags Cloudflare NS pairs and verification tokens | Tor → Cloudflare DNS |
| `tor_status` | Verifies the Tor circuit, exit IP | Tor |
| `tor_new_circuit` | New Tor circuits (normally a new exit) for the MCP server only; old and new exit | Tor |
| `reverse_lookup` | Domains sharing a nameserver (or an NS pair/set: intersection), MX host, or registrant value; DNSDB first (dated, `seen_after` filter), ViewDNS, SecurityTrails when named. Flags registrar-default/big-provider hosts; refuses per-domain privacy addresses | third-party databases only |
| `record_search` | Domains carrying a DNS value: exact, case-sensitive TXT tokens (`google-site-verification=`, `MS=`, ...) plus case/containing variants; NS/MX like `reverse_lookup` | third-party databases only |
| `shodan_search` | Shodan search with the total/facets from the free count endpoint first; a page of results spends 1 query credit (budgeted, reported) | Shodan only |
| `shodan_history` | Per-port banner timeline for an IP (title, hashes, server, cert, first/last seen) plus ready-made pivot queries; free | Shodan only |
| `censys_search` | Censys CenQL search over hosts, web properties and certificates (`web.hostname:"x"`, `cert.names:"x"`, `host.dns.names:"x"`, ...), or value counts with `by=<field>`; 1 credit per page, cursor paging | Censys only |
| `censys_history` | Censys event history for an IP: per-port spans (protocol, title, server, software, cert, JARM, SSH banner), every hostname that resolved to the IP with first/last seen, reverse DNS and a change list; 1 credit per 100 events, `days` / `max_pages` | Censys only |
| `censys_credits` | Censys organization credit balance and expiry (free) | Censys only |
| `fingerprint_search` | Hosts sharing a favicon, title/HTML/header/DOM hash, JARM or certificate; favicon/title/HTML hashes can be computed from files in the evidence store | Shodan only |
| `ct_search` | Certificate-transparency names for a domain and its subdomains (crt.sh), with validity windows, issuers and names on other domains sharing a certificate | crt.sh only |
| `otx_pulse` | One AlienVault OTX pulse (IDs come from `lookup`'s OTX pulses): author, dates, TLP, malware families, ATT&CK IDs, curated/aggregator flags, description and references (returned as untrusted text), and its indicators, paged, as entities "co-listed in OTX pulse <id>" | OTX only |
| `whois_history` | Dated WHOIS snapshots of a registered domain (VirusTotal historical WHOIS, public key) collapsed into periods with the changes between them: registrar transfers, re-registrations, name-server and registrant-contact changes, privacy services; registrar at creation. VirusTotal hashes contact values: equal hashes are a lead, privacy-service and placeholder values are flagged | VirusTotal only |
| `whois_history_bulk` | The same for up to 500 domains as a background job (poll with `bulk_status`), budget planned first; flags registrant values shared by several domains | VirusTotal only |
| `registration_batches` | Which domains were registered together: per domain the NS pair at registration, the registrar while on it, creation date and first passive-DNS sighting; per shared pair, how many domains use it. Graded batch / DNS-timing batch / same registrar / pair only, with the matched siblings and day gaps; re-registered domains flagged. Background job (`bulk_status`) | VirusTotal + passive DNS only |
| `wayback_versions` | Archived versions of one URL in the Wayback Machine: timestamp, status, type, content digest; a table of distinct contents (first/last capture) and the points where the content changed (`collapse`: digest, none, timestamp:N; date range; cursor paging) | archive.org only |
| `wayback_snapshot` | One archived capture as it was captured (no archive toolbar or rewritten links), saved to the evidence store and analysed like `active_fetch` (title, trackers, contacts, asset URLs, page hashes, the original response headers); `compare_to` adds a text diff against another capture | archive.org only |
| `baseline_check` | Background rate of a recurring name on random IPs (same ASN or global) via reverse passive DNS, with a verdict against your observed rate | DNSDB + RIPEstat only |
| `case_open` / `case_show` / `case_tag` / `case_add` / `case_list` / `case_close` | Local case store: results' entities collected per investigation with tiers (pivot / detect / review / context) | local only |
| `export` | A case as a JSON or CSV file for report scripts, defanged by default, filtered by tier | local only |
| `urlscan_result` | Reads a stored urlscan.io scan: verdict, redirects, contacted/linked hosts, form fields, plus trackers, indicators and statically decoded inline payloads from the stored page, DOM and scripts (nothing executed) | urlscan.io only |
| `bulk_lookup` / `bulk_status` | Passive triage of up to 500 targets as a job: budget planned up front (refuse or trim), one compact row per target, shared /24 networks, entities ranked by how many targets they connect | third-party providers only |
| `evidence_list` / `evidence_get` | List and read records in the local evidence store (URL, time, Tor exit, headers, flags, hashes); text bodies only, capped; binary returns its hash | none (local files) |
| `vt_search` | VirusTotal Intelligence search: files by what they contain (`content:`) or did in a sandbox (`behaviour:`, `behaviour_network:`), by imphash, dates, detections; or `kind` + `value` to have the query built (`screenconnect_thumbprint`, `relay`, ...). One hash entity per file, cursor paging, optional dated evidence record. Needs a key whose account has Intelligence search quota; refused without sending anything otherwise | VirusTotal only |
| `vt_relations_sweep` | Incremental sweeps of a VirusTotal relation (default `itw_urls`) for up to 50 targets: the full list is kept on disk, later runs cost 1 call when page 1's total is unchanged and report only the new items (and those no longer listed) | VirusTotal only |
| `vt_relations` | VirusTotal relationships: for a domain/IP, files that contact it, were downloaded from it or contain it; for a file hash, contacted domains/IPs/URLs, download URLs, parent and dropped files (premium key); passive DNS `resolutions` / `subdomains` on request. Paged with a cursor | VirusTotal only |
| `vt_file` | VirusTotal file report for an MD5/SHA-1/SHA-256: detections, names, submission dates, imphash, signer, exiftool/installer metadata, hosts named in that metadata. `behaviour=true`: sandbox summary (command lines, services, DNS, traffic, HTTP, registry keys, mutexes) and remote-access agent config (ScreenConnect, MeshCentral, TacticalRMM; enrollment secrets hashed); per-sandbox reports when the summary falls short or with `behaviour="full"` | VirusTotal only |
| `bazaar_file` | MalwareBazaar (abuse.ch) report for an MD5/SHA-1/SHA-256: family, tags, first/last seen, delivery method, imphash/TLSH/ssdeep, code-signing certificates (with abuse.ch blocklist flag), YARA rules, vendor verdicts, plus the YARAify rules and ClamAV signatures that matched (also for files MalwareBazaar doesn't hold). Never downloads the sample | abuse.ch only (`ABUSECH_API_KEY`) |
| `file_lookup` | Every malware source with a key for one hash, side by side (VirusTotal, MalwareBazaar + YARAify, Hybrid Analysis, Triage): which sources know the file, each one's verdict, family names, names, signers, earliest first seen; each source's report below, entities merged. `lookup` with a hash as target returns the same | VirusTotal, abuse.ch, Hybrid Analysis, Triage (each only with its key) |
| `malware_contacts` | Which malware samples contacted, were downloaded from or link to a domain, IP or URL: VirusTotal communicating / downloaded / referrer files, Hybrid Analysis and Triage sandbox samples, ThreatFox IOCs and URLhaus URLs, merged per hash with families, verdicts and dates; warns on CDN and popular hosts | VirusTotal, Hybrid Analysis, Triage, abuse.ch (each only with its key) |
| `similar_samples` | Sibling samples sharing an attribute: imphash, tlsh, telfhash, gimphash, dhash_icon, signer, issuer, serial, yara, clamav (MalwareBazaar); similar_to, imphash, ssdeep, authentihash, filename (Hybrid Analysis); family, tag (all three, Triage too). `file_lookup` suggests the calls in `file_summary.pivot_queries` | abuse.ch, Hybrid Analysis, Triage |
| `triage_file` | Triage (tria.ge) report for a hash: score, family, signatures with ATT&CK ids, contacted hosts and the malware configuration Triage's parsers extracted (C2 servers, botnet / campaign, mutexes, dropper URLs). Never submits | Triage only (`TRIAGE_API_KEY`) |
| `ha_file` | Hybrid Analysis (Falcon Sandbox) report for a hash: verdict, family, threat score, AV share, related hashes, and the newest sandbox run's contacted domains and hosts, dropped files, MITRE ATT&CK techniques, signatures and command lines. Never submits | Hybrid Analysis only (`HYBRIDANALYSIS_API_KEY`) |
| `vt_download` | *With `--allow-downloads` only.* Saves one sample from VirusTotal to the evidence folder (read-only, hash-verified, never returned or run); needs a key with download privileges | VirusTotal only |
| `shodan_scan` / `shodan_scan_status` | *With `--allow-scans` only.* Asks Shodan to scan one public IP (or a domain's A records, at most 4 by default, CDN edges skipped) now. `dry_run` (the default over MCP) returns the IPs, credits needed and credits left without sending anything; the assistant is told to show that and ask first. One scan credit per IP; refused in passive-only mode; Shodan won't rescan an IP crawled in the last 24 hours. `shodan_scan_status` (free) reports SUBMITTING / QUEUE / PROCESSING / DONE and then the services Shodan reports (ports, products, titles, certificates, CVEs; banners from this scan marked `new_in_scan`) | **Shodan's scanners contact the target**; results become public in Shodan |
| `active_fetch` | *With `--allow-active` only.* One GET through Tor: status, redirects, headers, title, body SHA-256, TLS certificate, asset URLs, analytics/ad IDs and contact handles found in the page, and flags for obfuscated inline scripts and `<noscript>` decoys. `follow_redirects: false` returns the first answer (a 30x and its `location`); `verify_tls: false` accepts a self-signed certificate (bare IPs) and reports it as evidence. Failures carry `error_class`: `tor_unavailable` (nothing sent), `connection_refused`, `timeout`, `tls_error`, `unreachable`; a 4xx/5xx answer comes back whole with `http_error`. Saves the body as evidence (below); `evidence_tag` groups a run's records for `evidence_list(tag=...)`; `new_circuit: true` sends the call on a one-off circuit (another exit); `route.exit_ip` says which exit | **the target, via Tor** |
| `asset_hash` | *With `--allow-active` only.* SHA-256 of one asset (up to 20 MB) through Tor; `save_evidence: true` keeps the file | **the target, via Tor** |

Also: the `stealthops://methodology` resource (passive-first playbook, pivot techniques, attribution language) and an `investigate_target` prompt.

Every tool returns the same JSON shape (`schema_version: 1`), with an `entities` list in which each observation carries its `source`, `relations`, `first_seen`/`last_seen` and `link`. Lists inside provider data are cut to 10 items; `entities` is complete and paged (`next_offset`; later pages return entities only). `summary: true` returns provider data as counts (automatic for very large results). Providers that didn't run are listed in `skipped` with the reason (e.g. `missing_api_key`), and partial provider failures appear in `warnings`. `defang: true` defangs indicators.

`lookup` also flags noise: a `noise` block reports suspected wildcard DNS (with the evidence), CDN or mass-shared-hosting IPs, and known benign scanners (GreyNoise "benign", e.g. Shodan), and the entities those make unreliable carry a `noise` tag and are listed last. Cached results are tied to the StealthOps version, so an upgrade never serves results from the old build; `fresh: true` re-queries.

Registry lookups ask registries, never the target. To route them through Tor too, start the server with `stealthops mcp --mode strict`.

**Privacy model**

- **Local only:** stdio transport, no network listener, no telemetry. Outbound traffic goes only to the providers, registries and Tor that a tool uses.
- **Passive by default:** passive tools never contact the target or its nameservers (no live DNS, PTR or header fetch; MXToolbox and urlscan scan submission are excluded).
- **Active tools are opt-in and Tor-only:** without `--allow-active` they don't exist. With it, every request goes through a Tor circuit verified within the last 60 seconds, with no direct fallback and no parameter to enable one. If Tor is down the tool returns `{"error": "tor_unavailable", "sent": false}` and sends nothing. Requests are GET-only, cookieless, and refuse private and loopback addresses. v3 `.onion` addresses are allowed (checksum-checked, resolved by Tor, never locally; longer timeouts and one retry on a new circuit); `advertised_on` checks a saved clearnet page for the onion address.
- **Quotas are enforced:** the same provider budgets as every other interface (see [Budgets and caching](#budgets-and-caching)); each result carries a `quota` block, and `bulk_lookup` plans the budget before it starts.
- **Keys stay local:** API keys are never included in tool results, errors or logs.
- **Evidence files:** each `active_fetch` saves the response body and a JSON record (URL, time, Tor exit IP, headers with cookie values removed, flags) under `%LOCALAPPDATA%\StealthOps\evidence\` (Linux: `~/.config/stealthops/evidence/`; override with `STEALTHOPS_EVIDENCE_DIR`). Bodies are stored once per SHA-256 as read-only `.bin` files and, on Windows, marked as downloaded from the internet, so they never run on a double-click. `index.jsonl` lists every fetch. Pass `save_evidence: false` to skip.
- **Results go to your AI provider:** anything a tool returns becomes part of the conversation. Keep that in mind for victim data.

### Using StealthOps from your own Python scripts

The service layer the MCP server uses can be imported directly, sharing keys, budgets, cache and key redaction with every other interface:

```python
from stealthops import StealthService

svc = StealthService(max_result_bytes=None)   # whole results; the default is shaped for an AI context
page = svc.urlscan_search('filename:"gtm.js?id=GTM-XXXXXXX"', limit=100)
hits = svc.shodan_search("http.title_hash:123456789")              # each match carries html_assets
host = svc.shodan_history("198.51.100.7", include_html=True)       # page HTML per span (64 KB cap)
scan = svc.urlscan_result(uuid, body=False, dom=False, scripts=False, requests_limit=500)  # one call; scan["hashes"]

live = StealthService(max_result_bytes=None, allow_active=True)    # active tools contact the target (via Tor)
page = live.active_fetch("https://panel.example/", follow_redirects=False, evidence_tag="run 2026-12-06")
kit = live.asset_hash("https://panel.example/assets/app.js", copy_to="builds")  # read-only copy, SHA-256 checked
```

Active tools are off unless you ask for them: `active_fetch` and `asset_hash` return `{"error": "active_disabled", "sent": false}` and contact nothing unless the service was created with `allow_active=True` (the MCP server passes its `--allow-active` flag). Shodan on-demand scans likewise need `StealthService(allow_scans=True)` (else `scans_disabled`) and are refused when `passive_only=True`: `svc.shodan_scan(ip, dry_run=True)` shows the plan, `svc.shodan_scan(ip, wait=True, timeout=300)` submits and returns the services once Shodan is done, `svc.shodan_scan_status(scan_id)` checks later. Nothing else in the library touches the target.

The methods listed in `stealthops.service.STABLE_METHODS` keep their names, parameters and result shape (`schema_version: 1`; keys may be added, never removed). Methods starting with `_` are internal. Results say when your input was changed: `urlscan_search` sets `query_rewritten_from` when it rewrote a bare tracker ID into the `filename:` form urlscan can match. With the default `max_result_bytes`, a result that would be too large is cut to whole rows with a way to reach the rest (`next_cursor` for urlscan searches, `next_rows_offset` for bulk jobs, `next_offset` for entities).

Shodan matches and history spans carry `html_assets`: the page's script and stylesheet URLs with their query strings (asset names identify a kit build; `?v=` stamps often record the install time). A history span ends when they change. History is grouped by port key (`"443/tcp"`); each span also has integer `port` and `transport`, like search matches.

`urlscan_result` puts every response SHA-256 in a top-level `hashes` list; `data.resource_hashes` is their count. Passive DNS rows keep `rdata` as the provider's list of values (a TXT value may contain `, `); `rdata_text` is the joined form for display. In library mode, `bulk_status` keeps every target per shared entity and gives each row its own `entities` (type, value, sources).

`active_fetch` decodes pages with the charset the server declares, else the page's `<meta charset>`, else UTF-8 when the bytes are valid UTF-8, else a detected encoding; `encoding` says which (stored urlscan bodies are decoded the same way). `user_agent` replaces the default browser User-Agent per call. `evidence_list(tag_prefix=...)` lists every run whose tag starts with a prefix. `asset_hash(copy_to=<folder>)` writes a read-only copy named after the URL's file name (a different file with the same name gets the SHA-256 added, never overwritten); with `save_evidence=True` the evidence store's own copy is at `evidence.body_path`. `copy_to` is library-only: the MCP tool doesn't offer it.

`active_fetch` is safe to call from several threads: each call uses its own connection and checks Tor (or reuses a check under a minute old) before sending anything. `dns_history(subdomain_limit=...)` sets the rows per subdomain query (default 60); `subdomain_limit_hit` and a warning say when it was reached. A DNSDB query that times out is retried once with a longer timeout; if it still fails, the result keeps what arrived and carries a top-level `partial` warning naming the query. Every DNSDB HTTP query counts against the DNSDB budget (a domain lookup is several queries: exact name, subdomain list, one per record type); results carry `calls_made`.

---

## Advanced

### Deployment modes

| Mode | How to activate | Auth | API keys |
|---|---|---|---|
| **Personal** | default | none | `--configure-keys` or env vars |
| **Server** | `SERVER_MODE=1` | form login | per-user, encrypted in SQLite |
| **Training** | `TRAINING_MODE=1` | HTTP Basic Auth | env vars, shared |

### Server mode

Multi-user web deployment with per-user encrypted API key storage. Users log in and manage their own keys via the web Settings page.

```bash
python main.py --generate-fernet-key          # generate encryption key (once)
python main.py --create-user alice
SERVER_MODE=1 FERNET_KEY=<key> python main.py --web
```

Admin key management:

```bash
python main.py --set-key virustotal <key> --all-users
python main.py --copy-keys alice bob
python main.py --list-users
```

### Training mode

For shared workshop deployments. Enables HTTP Basic Auth, 24-hour result cache, elevated rate limits, and runs all available providers on every query (provider selection is hidden from participants).

```bash
TRAINING_MODE=1 TRAINING_AUTH_USER=stealthops TRAINING_AUTH_PASS=<passphrase> python main.py --web
```

### Cloud / Docker deployment

The `deploy/` directory contains:

| Script | Platform | Purpose |
|---|---|---|
| `deploy/create-vm.sh` | GCP | Provision an e2-small VM, open firewall, print IP |
| `deploy/vm-setup.sh` | Any VM | Install Docker + nginx, issue Let's Encrypt cert, start container |
| `deploy/azure.sh` | Azure | Deploy to Azure Container Apps |
| `deploy/gcp.sh` | GCP | Deploy to Cloud Run (serverless, legacy) |

**VM approach** (recommended for training events — works on GCP, Azure, AWS, or any Linux VM):

```bash
# GCP — provision VM from Cloud Shell
bash deploy/create-vm.sh <name> <gcp-project-id> <zone> <domain>

# Azure / AWS — provision a Linux VM manually, then SSH in and run:
bash deploy/vm-setup.sh <subdomain.yourdomain.com> <email>

# Redeploy after a code change
git pull && sudo docker compose build --no-cache && sudo docker compose up -d
```

`vm-setup.sh` is cloud-agnostic — it only needs a Linux VM with a public IP and ports 80/443 open. `create-vm.sh` is the GCP-specific provisioning step.

To run other services on the same host, put them in a `docker-compose.override.yml` next to `docker-compose.yml` (Docker Compose loads it automatically) and their nginx `location` blocks in `/etc/nginx/stealthops.d/*.conf`.

**Azure Container Apps:**

```bash
bash deploy/azure.sh <resource-group> [location] [app-name] [env-name]
# e.g.: bash deploy/azure.sh rg-stealthops eastus stealthops stealthops-env
```

---

## Build from source

Requires Python 3.12:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py --console
```

Build standalone binaries:

```powershell
.\scripts\build.ps1              # Windows EXE → dist\windows\stealthops.exe
bash ./scripts/build-linux.sh    # Linux binary → dist/linux/stealthops (run in WSL2)
.\scripts\release.ps1 v1.2.3     # Stamp version, build both, publish GitHub release
```

Tests: `pip install -r requirements-dev.txt` then `python -m pytest tests` (no network: every test runs in a jail that blocks real connections). README screenshots: `python scripts/screenshots.py` (see its docstring).

---

## Changelog

Full notes are on the [releases page](https://github.com/presack/StealthOps/releases).

- **v1.1.69**: `vt_search` (console `vts`): VirusTotal Intelligence search by file content, sandbox behaviour, network contacts or imphash, with query helpers for ScreenConnect instance thumbprints and relays; `vt_file` suggests the searches for remote-access configs it finds; needs a key whose account has Intelligence search quota (refused without sending anything otherwise), with its own monthly search budget. Cloud hosting marks Akamai, Imperva and CDN77 as CDN and WordPress.com / VIP, Squarespace, Wix, GitHub Pages, GoDaddy and Bluehost as shared website platforms (co-hosted names are unrelated and noise-tagged), and adds Yandex Cloud. The web dashboard accepts a file hash and shows the side-by-side malware report.
- **v1.1.68**: Cloud hosting now names clouds without a published range list (Tencent, Alibaba, Huawei, DigitalOcean, Vultr, Linode, Hetzner, OVH, Contabo and more) from the AS that announces the prefix, with a GeoLite region and a leased-space caveat. `registration_batches` (console `batches`) grades which domains were registered together from the NS pair, the registrar while on it, creation and first-DNS dates and how widely the pair is shared. `vt_relations_sweep` (console `vtsweep`) keeps a relation such as `itw_urls` on disk and reports only what is new, for 1 call when nothing changed. Malware pivots tag files no source flags (`benign_common_file`, `no_detections`), list them last and keep them out of family counts; `file_lookup` says when a file looks benign; placeholder values ("Unknown", all zeros) are never suggested as pivots. `list_providers` and `tor_status` report the running and installed versions and warn when the MCP server needs a restart. Job planners read each VirusTotal key's own quota before planning (a plan could refuse on the 500/day default). The console renders lists of rows in a result one row per line.
- **v1.1.67**: Every query checks its IPs against the Tor Project exit and relay lists already on disk (new TOR section; no request of its own, and MCP `lookup` gains `tor`); the `tr` provider output is compact. Console: service-backed commands (a file hash, `samples`, `similar`, `reverse`, ...) show the progress spinner, hashes and URLs are never cut, results are no longer shrunk for an AI context, `full` re-shows the last such result in full, and suggested pivots print as console commands. `file_lookup` summary: VirusTotal verdict matches its own block, CVE labels listed as exploits, Hybrid Analysis environments counted; MalwareBazaar report links are no longer entities.
- **v1.1.66**: Malware samples ↔ infrastructure: `malware_contacts` (console `samples <target>`) lists the samples that contacted a domain, IP or URL across VirusTotal, Hybrid Analysis, Triage, ThreatFox and URLhaus; `similar_samples` (console `similar <kind> <value>`) finds siblings by imphash, icon hash, signing certificate, YARA rule, Hybrid Analysis similarity and more; `file_lookup` suggests those pivots, MalwareBazaar reports add ThreatFox C2 IOCs and URLhaus download URLs for the file, and VirusTotal file reports add IDS alerts (with destinations) and Sigma rules from its sandboxes. Azure IP ranges join the cloud hosting attribution (weekly Service Tags; Front Door marked as CDN). A file hash typed at the console (or `file <hash>`, or a hash as MCP `lookup` target) gets every malware source with a key side by side: VirusTotal, MalwareBazaar + YARAify, Hybrid Analysis and the new Triage (tria.ge) provider (`tg`, `TRIAGE_API_KEY`: samples that contacted a domain or IP; `tg <hash>` / `triage_file` with the extracted malware config). The VirusTotal budget follows each key's own quota, and the key with the most quota left is tried first. A key list inherited from a shell opened before a key was added is replaced by the fuller Windows user variable. DNSDB folds rotating HTTPS/SVCB records (ECH key changes) into one row per name; Mnemonic explains an empty answer.
- **v1.1.65**: Reference lists (cloud ranges, Tor exits and relays, SSL Blacklist, Feodo Tracker, Spamhaus DROP) load and refresh in the background when the console, web dashboard or MCP server starts, and are kept on disk, so a new process (including a one-shot CLI lookup) no longer downloads them again; a lookup waits only when a list has never been downloaded.
- **v1.1.64**: Cloud hosting for every IP: which AWS (service and region), Google Cloud, Oracle Cloud, Cloudflare or Fastly range holds it, from the providers' published lists (downloaded daily, matched locally). AWS signals for domains from DNS (SES verification token, SES mail, Route 53, AWS services behind CNAMEs with region) and an inventory of service verification tokens (Meta, Apple, Atlassian, DocuSign, ...), also in `ns_lookup`. New providers: Hybrid Analysis (`ha`, `HYBRIDANALYSIS_API_KEY`: sandbox samples that contacted a domain or IP; `ha <hash>` / `ha_file` for a sample's sandbox report), Mnemonic passive DNS (`mn`, free: used when DNSDB has no key or fails), Tor relays (`tr`, free: Tor exit and relay check). `bazaar_file` adds YARAify rule matches; server certificates in Shodan results and active fetches are checked against the abuse.ch SSL Blacklist. `stealthops new-case <folder>` starts an investigation folder with a `CLAUDE.md` for Claude Code (also a release download). `whois_history` bulk with `ns_filter` lists domains without history or with failed lookups; onion `advertised_on` prefers the exact page; ViewDNS WHOIS retries a slow answer once.
- **v1.1.63**: New providers: abuse.ch (`ach`: ThreatFox IOCs, URLhaus URLs and payloads, Feodo C2 list; `ABUSECH_API_KEY`), PeeringDB (`pdb`, ASN profile: network type, exchanges, data centres, organisation; optional `PEERINGDB_API_KEY`), Spamhaus DROP for IPs (was ASN only). `bazaar_file` / console `mb <hash>`: MalwareBazaar sample report. RIPEstat: RIR transfers, RPKI status, RIPE object history for IPs; upstream/downstream neighbours and transfers for ASNs. ViewDNS parsing fixes (spam blacklists, registrant, reverse-IP dates and totals); `whois_history(ns_filter=)` shows which registrar held a domain while it used given name servers. The MCP server and library now pick up a key set as a Windows user variable even when the process started before it existed.
- **v1.1.53**: Wayback returns the archived URL list (address, first capture, HTTP status, type), not only the count: at most 200 URLs by default (`WAYBACK_URL_LIMIT`, up to 1000), with a 2 MB read cap and a 35 s deadline; a cut list is marked partial, and an Internet Archive outage page gives a short message. Failed or partial Wayback results are no longer cached, so a retry fetches again. Internal refactor with no behaviour change: the service, query engine, console and web dashboard are split into smaller modules; heavy libraries load on first use, so start-up is faster; a lint test catches missing imports. The Linux build runs on the WSL file system (builds on `/mnt/c` could hang), and a release stops if a built binary reports the wrong version.
- **v1.1.52**: WSL picks up Windows keys: inside WSL the Linux binary reads API keys kept as Windows user environment variables (through `reg.exe`), so every distro sees them without copies in `~/.bashrc`. Order: shell environment, then `keys.env`, then Windows; only StealthOps' own variable names are read; long-running processes (MCP server) see Windows changes within 30 s; `providers` labels the source; `STEALTHOPS_WINDOWS_KEYS=off` disables it. The Windows installer now links `stealthops` in every WSL distro, not only the default one.
- **v1.1.51**: Tor circuits per process: every StealthOps process (console, MCP server, CLI run, web) sends its own random SOCKS username, so Tor gives it circuits of its own and it shares exits with nothing else. Console `tor new` (new circuits for this console, old -> new exit) and `tor new all` (Tor NEWNYM via the local control port, for every program on that Tor). MCP `tor_new_circuit` and `new_circuit: true` on `active_fetch` / `asset_hash` (a one-off circuit for that call); active results report `exit_ip` and `exit_checked_at`, and a timeout suggests retrying on another exit. Library: `tor_new_circuit()`, `tor_new_identity()`; `TorEngine.new_circuit()`, `newnym()` / `new_identity()`, `proxy_url_for(key)`.
- **v1.1.50**: Shodan on-demand scans: `shodan scan <ip|domain> [wait]` in the console (shows the IPs, the scan credits it costs and what the account has left, then asks), `shodan_scan` / `shodan_scan_status` MCP tools behind the new `--allow-scans` flag (also offered by `mcp setup`; dry run by default), and `StealthService(allow_scans=True)` for scripts. Shodan's scanners contact the target, never this machine; the results become public in Shodan. One public IP, or a domain's A records (at most 4 by default, `STEALTHOPS_SHODAN_SCAN_MAX_IPS`; CDN edges skipped); private, reserved and documentation addresses, CIDR ranges and lists are refused before anything is sent. Refused in passive-only mode. New `shodan_scan` budget that follows the account's scan credits; the key with the most scan credits goes first, the next key on a refusal. Results show the services Shodan now reports (ports, products, titles, certificates, CVEs), marking banners collected by this scan, and feed an open case. `providers` shows each Shodan key's plan, query and scan credits. README changelog order fixed.
- **v1.1.49**: Console: Enter on an empty prompt shows `status`; Ctrl-L clears the screen in Windows consoles too; the status shows the Tor exit IP and how many enrichment providers are ready; `providers` explains how to add keys (set-key, keys.env path, environment variable names). RIPEstat now covers IPs: registered networks, abuse contact, route objects with dates, origin-AS history, GeoLite country, and a possible-leased-space flag with its reasons. Censys: `fields=[...]` values are returned with each search hit (v1.1.48 dropped them); SSH host key and HASSH in host and search results, and a host-key change splits history spans.
- **v1.1.48**: Web: **All applicable providers** is the default (the provider boxes gray out until you untick it); free providers always run; the box reads "Domain, URL, IP, or ASN"; ASN results show the RDAP autnum record; failed header fetches get a **Retry** link; provider report pages are links. crt.sh is now an enrichment provider (`crt`), so it runs with the other free providers. Enrichment providers run in parallel (a domain with every provider is several times faster). BGPView shut down and was removed; RIPEstat supplies the bulk `IPv4 Prefixes` column and waits longer for large networks. Censys: search hits carry matched-service detail (title, body hash, asset URLs, resource hashes), `fields` passthrough, history spans split on changed asset URLs and count distinct bodies, `censys_credits()`. Domain WHOIS summary aligns the registrar under the domain. Fixed: restarting after `update` in the console crashed the Windows build.
- **v1.1.47**: Censys rebuilt on the Platform API. Your organization ID is a setting (`set-key censys_org <uuid>`, wizard, web settings, CLI `--set-key`, or `CENSYS_ORGANIZATION_ID`; validated as a UUID): without it Censys treats a paid token as free. IP lookups now show software, titles, server, certificate and favicon hash per service, hostnames resolving to the IP, and CVEs with KEV/EPSS; domains and URLs are supported (web properties, certificates and hosts carrying the name, subdomains, look-alike hostnames kept apart). New `censys history <ip> [days=N] [pages=N]` (per-port spans, forward/reverse DNS over time, changes) and `censys search|count <query> [by=<field>]` in the console, as MCP tools and library methods. The org credit balance caps the Censys budget (`providers` / `list_providers` show it); up to 3 Censys requests run at once with retries on "too many active requests" and timeouts. History tables (Censys and Shodan per-port spans) now render in the console.
- **v1.1.46**: Shodan works on domains: one search credit per lookup (counted against the Shodan search budget; free counts only once it is spent) lists the hosts for `hostname:<domain>` grouped by IP, possible origin servers first and CDN edges last (including Akamai edge servers in ISP address space, recognized from the banner), with ports, titles, software, CVEs, non-web services and subdomains, plus a free count of hosts serving the domain's certificate under another name. Console `mcp` / `mcp setup` / `mcp test` / `mcp remove` for MCP registration. The banner's new "Target Contact" line shows passive and header state together. No more python-whois socket errors printed over the spinner (TLDs such as .dev have no port-43 server), and no cache-migration notice.
- **v1.1.45**: library scripts can no longer contact a target by accident: `active_fetch` / `asset_hash` need `StealthService(allow_active=True)` (the MCP server passes `--allow-active`). UTF-8 pages served without a charset are no longer garbled (charset from header, `<meta>`, UTF-8 check or detection; `encoding` reported; urlscan bodies too). `dns_history(subdomain_limit=)` with `subdomain_limit_hit`; DNSDB timeouts retried once (including read timeouts during the download, which `requests` reports as connection errors), then a top-level partial warning. `asset_hash(copy_to=)` read-only copies; `user_agent` per call; `evidence_list(tag_prefix=)`.
- **v1.1.44**: `dns_history` no longer loses records near the domain itself: SOA churn (often most of a domain's rrsets) used to fill the 25-row limit before being dropped, hiding NS/MX/TXT/AAAA history; now it is dropped first and counted in `dropped`, with `scope`, `rrset_limit` and `rrtype` (a real typed query) and a warning when rows were cut. Passive DNS `rdata` is a list (multi-address rows now give an entity per address). Every DNSDB HTTP query is counted, not one per lookup. Library mode: no automatic summary of large `lookup`/`dns_history` results; bulk rows list their own entities and shared entities keep every target. `active_fetch`: `follow_redirects`, `verify_tls` with the certificate as evidence, `error_class`, `evidence_tag`; Shodan history spans carry `port`/`transport`.
- **v1.1.43**: Strict mode no longer reports Tor as unavailable while it works: one slow or refused request through Tor used to mark Tor down for every lookup running alongside it (DNS, RDAP, tenant, Tranco). The circuit check now runs once for all of them and is retried before Tor counts as down; a failed request stays that request's own error; the message says why. Library use: `from stealthops import StealthService`, `max_result_bytes=None` for whole results, `STABLE_METHODS`; Shodan matches and history spans carry `html_assets` (search banners are requested unminified so the page HTML is there), `include_html`; Shodan keys ordered by query credits with 403 fallback, plans per key in `list_providers`, the search budget follows the account; key sources shown and Windows user-level keys picked up while running; urlscan pages cut to whole rows with a cursor that reaches the rest (bulk rows likewise); `urlscan_result(body=False, requests_limit=..)` and every response hash in `hashes`; one cache file for every entry point.
- **v1.1.42**: the console prompt shows the routing mode (color-coded, plus passive and the open case); the banner's "Block Non-TOR" line became "If Tor Fails", which says what happens in the current mode; console lookups take enrichment from the per-provider cache (a provider error is never replayed from cache; cached results follow the current `enrich` setting); `mode strict` (and `--mode strict`) now blocks the direct fallback when Tor is down (`block off` / `--no-block-non-tor` re-allow it); `fp` console command for fingerprint searches; `--providers` output can be piped or redirected on Windows.
- **v1.1.41**: internal refactor, no behaviour change: the code now lives in the `stealthops/` package (`python main.py` still works, `python -m stealthops` too) and the tests are grouped by feature.
- **v1.1.40**: README rewrite (overview, budgets and caching, current Tor behaviour) and new screenshots (`scripts/screenshots.py` regenerates them); certificate e-mail SANs are e-mail entities; the enrichment consensus says "unknown" when nothing could be scored; `--web --mode` is honoured.
- **v1.1.39**: console case store (`case open|show|tag|add|list|close`, `export`) that records every lookup and pivot while a case is open, and `baseline`; web UI **Passive only** switch and a Context panel (Tranco popularity, noise checks).
- **v1.1.38**: console pivot commands (`reverse`, `record`, `ct`, `shodan history|count|search`, `urlscan search|result`, `more`) on the same service layer as MCP; a CONTEXT section in the report (Tranco popularity, known noise, CDN/shared infrastructure, wildcard DNS, benign scanners); Tranco popularity is now part of every domain lookup (free, routed like the tenant lookups).
- **v1.1.37**: provider budgets enforced in every mode (console, CLI, web, bulk), shown under `providers`; the CLI reuses the 6-hour result cache (`--no-cache`); `stealthops --bulk FILE`; clean `--json` output.
- **v1.1.36**: the console opens at once while Tor downloads or starts in the background (the banner shows the progress and a notice says when it's ready); `headers on` reports whether Tor is up, and `headers` fetches the last target's headers on demand; header fetches in stealth/strict never fall back to a direct connection (the request isn't sent if Tor is down). MCP fixes from the research-instance retest: favicon hashes only from real images, shared-host and mass-issued-certificate results tagged as noise, `first_seen_after` and a `complete` flag for busy NS pairs, a query count and cap for `baseline_check`, oversized results shrunk to about 40 KB, a repeating-key XOR decoder, cleaner bulk ASN/country values, Shodan span and generic-title fixes, a known-noise list that reloads when edited, and export defanging in relations and notes.
- **v1.1.35**: local case store with tiers and `export` (JSON/CSV), `baseline_check`, `ct_search` (crt.sh), Tranco popularity in domain lookups; IP ASN via RIPEstat before port-43 WHOIS (faster, fills gaps); the web home page no longer fetches the Tor download index on every load.
- **v1.1.34**: `urlscan_result` MCP tool with a safe static decoder (`decode.py`: base64/atob, fromCharCode, escape runs, XOR arrays, single-byte XOR); decoded indicators are marked `extracted_from: decoded_inline_payload`.
- **v1.1.33**: `bulk_lookup` / `bulk_status` MCP tools: bulk triage with an up-front budget plan, background jobs, per-target rows, shared networks and cross-target entities.
- **v1.1.32**: `shodan_search`, `shodan_history`, `fingerprint_search` MCP tools; Shodan-compatible favicon/title/HTML hashes in `active_fetch` and `asset_hash` results; Shodan search credits budgeted (default 100/month).
- **v1.1.31**: `reverse_lookup` (NS/NS-pair, MX, WHOIS) and `record_search` (TXT verification tokens, exact and variants) MCP tools, with noise warnings for shared hosts and refusal of per-domain privacy values.
- **v1.1.30**: known-noise list (`noise: known_junk_domain`, bundled + your own `known_noise.txt`); `evidence_list` / `evidence_get` MCP tools; `route.registry_via_tor` (accurate for cached results); `urlscan_search(distinct=...)` groups repeat scans.
- **v1.1.29**: `vt_relations` (VirusTotal file/infrastructure relationships) and opt-in `vt_download` (`--allow-downloads`) into the evidence store; console `vtrel` / `vtdl`.
- **v1.1.28**: AbuseIPDB comment grouping fixes (timestamps, schemeless reporter-tool URLs, UFW host names); privacy services named in `rdap_domain` (Porkbun, Domains By Proxy, Tucows, NameSilo, Dynadot, ...) with `contact_forms` and `redacted_for_privacy`; wildcard flag is `null` when no subdomain/passive-DNS provider ran; urlscan zero-hit tracker guidance and 10,000 count-ceiling warning.
- **v1.1.27**: OTX overhaul (50-pulse cap, curated vs aggregator pulses, pulse entities, `otx_*` geo); urlscan tracker-ID search via `filename:`.

## License

MIT
