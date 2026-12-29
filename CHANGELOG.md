# Changelog

Release notes per version, newest first. Binaries and checksums are on the [releases page](https://github.com/presack/StealthOps/releases); versions before v1.1.27 are described only by their [tags](https://github.com/presack/StealthOps/tags) and commit history.

## Unreleased

- `body_sha256_normalized` (v1.1.83) didn't match the page as served without Cloudflare's beacon: Cloudflare inserts the beacon `<script>` **and one line break** before `</body>`, and only the script was removed, so the result was one byte off. The line break after it is removed too now; checked against real pages fetched with and without the beacon. Hashes taken with v1.1.83 on pages that carried the beacon should be taken again.

## v1.1.83

- Page hashes behind Cloudflare: Cloudflare injects its Web Analytics beacon `<script>` (with a per-request id) into pages it serves to browser-like clients, and since v1.1.82 `active_fetch` sends a full browser header set, so the raw `body_sha256` of such a page changed on every fetch and never matched an origin-direct fetch or an older hash. HTML pages now also carry `body_sha256_normalized` (without that one element; equal to `body_sha256` when there is none), `normalized` (what was removed) and `fingerprints.html_hash_normalized`; `origin_check` reports and compares the normalized hash; `wayback_snapshot` does the same, and its comparison adds `same_body_normalized`. Other Cloudflare rewrites (email obfuscation, Rocket Loader) are listed in `cdn_rewrites`, not removed. `body_sha256` and the saved evidence stay the bytes as received. The beacon's token was already a `cloudflare_web_analytics` tracker entity.
- Browser profiles: `safari-mac` sends Safari 27.3.1 (was 26.1); new `firefox-mac` profile.

## v1.1.82

- `reverse_lookup` takes an end date: `first_seen_before` (with `first_seen_after`: domains first delegated to a name server inside the window) and `last_seen_before` (with `seen_after`: last seen inside it). On the busiest Cloudflare pairs even `first_seen_after` overflowed DNSDB's 10,000 rows, so pair intersections came back incomplete; a window of a day or two stays under it. Dates or UTC times (`2026-01-16T02:00Z`). Console `reverse ns <a> <b> first=… before=… lastbefore=…`.
- `ns_comove` (console `nsmove <a1,a2> <b1,b2> at=<time>`): which domains left one name server pair and arrived on another at about the same time? Four DNSDB window searches give the movers with arrival and departure times; the same search in the neighbouring windows grades the move `coordinated` (several domains, quiet baseline), `weak` (the move is routine) or `single`. `verify=N` reads each mover's NS history to confirm the old pair came right before. A shared Cloudflare pair is weak (pairs are reused); a pair-to-pair move made together points to one account.
- `active_fetch` / `asset_hash` send a whole browser header set in that browser's order, not only a User-Agent: `browser_profile` = `tor-browser` (default), `firefox-win`, `firefox-linux`, `chrome-win`, `chrome-mac`, `edge-win`, `safari-mac`. A `user_agent` alone now brings its browser's headers, so a Chrome UA no longer arrives with Firefox's Accept headers (Chrome and Edge get `sec-ch-ua` client hints built from the UA's own version). `headers={...}` adds allowed headers (Accept*, Referer, DNT, Sec-Fetch-*, Sec-CH-*; Cookie, Authorization, Host and Content-* refused); `request_headers` and `profile_note` say what was sent and what a header set can't hide (the TLS handshake is Python's). `asset_hash` sends the browser's asset request. The default User-Agent moves from Firefox 128 to Tor Browser's current one (Firefox ESR 153, "Win64; x64"); brotli is now a dependency, so `Accept-Encoding` can include `br` like a real browser.

## v1.1.81

- AlienVault OTX lookups also list the newest files OTX saw contacting the domain or IP (SHA-256, date, AV labels; one extra OTX call), as hash entities; `malware_contacts` merges them with the other sources.
- Malpedia (keyless; optional `MALPEDIA_API_KEY`): `malware_family` (console `mp family <name>`) and `threat_actor` (`mp actor <name>`) give what a family or actor is: the names vendors use, attribution, the newest reports, YARA rule names, link. Only exact name or alias matches are fetched; partial matches come back as candidates. `file_lookup` adds `family_context`, the Malpedia entries matching the family names the other sources gave. With a registered key, `malpedia_sample` (`mp <hash>`) checks Malpedia's reference corpus (not yet checked against a live key). Malpedia has no IP or domain search, so it never runs on indicators.
- Sandbox background: Microsoft's own top-level domains (`.microsoft`, `.office`, `.xbox`, `.windows`, `.bing`, `.skype`, `.azure`, `.hotmail`) are tagged like `microsoft.com`, so the Windows lock-screen image host, its URLs and the addresses behind it no longer show up as Triage leads. `triage_file` and `ha_file` entities now go through the same noise tagging as `vt_file`, so `ip <address>` lines in your own `known_noise.txt` apply to them too. A bare connection with no DNS name and no bytes exchanged gets a note (pre-cached system address or failed connection to a hard-coded IP) but stays untagged.
- Remote-access identifiers state their hash definition next to the value: `instance_key_hash_def` ("sha256(decoded PUBLICKEYBLOB, cut to its declared bit length)"; the text hash used before v1.1.57 doesn't match), `mesh_id_hash_def`, `auth_token_hash_def`.
- `registration_batches`: a domain whose first passive-DNS sighting is more than 90 days before its creation date gets `re_registered_likely` with the gap, and sibling comparisons using its DNS timing say the gap belongs to an earlier owner.
- `shodan_history`: per port `port_summary` (first/last seen, observations, `in_current_data`), plus `current_ports`, `history_window_start` and `banner_cap_hit`. Shodan returns at most 1,000 history banners, so on a busy address history may reach back only days: a warning says when a missing port may simply be older than the window, and which ports are in history but not in the current data.
- `asn_as_sets` and RIPEstat's holder hints check which registry holds the ASN first (IANA's ASN list, refreshed weekly). An ASN registered at ARIN, APNIC, LACNIC or AFRINIC is no longer reported as "deleted from RIPE" and no automatic name leads are followed; the RIPE as-sets that list it are still shown, as transit and peering leads.
- `comove` takes `names_from=` (apex domains) or `case=` (a case's domain entities) and expands them into the host names passive DNS saw under each apex (DNSDB, up to `per_apex` names each, most recently seen first); console `comove from=a.example,b.example per=10` / `comove case=<name>`. Operators usually move subdomains, not apex names.
- Job results: `bulk_status` answers for every background job say where the data is (`result_shape`: top level, `results` empty); documented in the tool description and the README.
- `censys_search` with `fields=` keeps each hit's IP, ASN, country, ports and link. Censys returns only the fields asked for, so certificate or title searches came back with `ip: null`; the basic host / website / certificate fields are now always requested too. Censys leaves out `matched_services` in that mode (a warning says so).
- `censys_history`: a span opened by an HTTP scan no longer inherits the previous page's title, server header or build files (`html_assets`). A panel replaced by a default nginx "400 Bad Request" page used to show the panel's script and stylesheet names on the 400 span. A certificate change seen by a TLS scan still carries the page over.
- `censys_history_bulk` (console `censys bulk <ip,ip..>`): Censys histories for up to 50 IPs (plus controls) as one job, with short rows (per port the current title / status / certificate / server with first and last seen, every title with its last sighting, the changes) and co-change events: IPs whose service changed to the same new title, status, certificate or server within `window_hours`, graded weak when a control host made the same change. Credits are planned first; it shares `censys_history`'s cache.
- `active_fetch` origin check: `host_header=` (and `sni=`, which defaults to it) on an `https://<ip>/` URL asks that IP for a host name, the usual way to confirm the origin behind a CDN. `origin_check` gives the status, title, body SHA-256 and whether the certificate covers the name; redirects aren't followed by default there. Still Tor-only and GET-only.
- `vt_relations_sweep`: `possibly_capped` when a complete sweep ends well short of the total VirusTotal states, `total_unchanged_since` (when VirusTotal's total last changed) and an `order_note` (items come in no date order). Checked live: VirusTotal pages past 100 pages (a public test file paged beyond 4,400 of its 16,196 URLs), so a total that stays put means VirusTotal records no new sightings, not a paging cap.

## v1.1.80

- Triage (tria.ge) checked against a live researcher key and tuned:
  - **File reports** (`triage_file`, `tg <hash>`, `file_lookup`) now read the behavioral runs too: connections with destination port, domain, protocol and process; DNS answers with CNAME chains; HTTP requests with status; command lines. That's 3-4 calls, about 2 s. The sandbox's DNS resolver, certificate-revocation hosts and Windows background (including addresses behind their CNAME chains) are tagged `sandbox_background`. Loopback addresses are dropped. Samples that scan or spread (more than 100 connections, e.g. Mirai) keep only the destinations they chose by name, so scan targets and exploit URLs no longer become leads (one sample went from 61 entities to 11). Reports add `tlsh` and signature descriptions. The console now shows a readable report: score, family, config with C2 / botnet / mutex, connections, DNS, HTTP, command lines, ATT&CK, signatures.
  - **Domain / IP searches:** Triage's search rows carry no score or family, so every sample showed "0 scored 8+". Score, tags and family are now read for the 5 newest samples (`/summary`), and `similar_samples` gets the same. URL targets search their host (Triage's `url:` search took over a minute). An IP with no hits says so with a caution: Triage's IP index misses many contacted addresses. "More samples" is reported only for a full page (Triage's `next` cursor is set even on a short one).
  - The per-minute budget is raised from 30 to 60 (no rate-limit headers; no 429s seen), and the "not yet checked against a live answer" warnings are gone.

- `otx_pulse(focus=)` no longer says `not_listed` when it stopped before the pulse's last page (research feedback: a 14,640-indicator pulse was cut at 5,000). It now reads up to 60 pages (30,000 indicators, cached a day; `focus_max_pages=` for more). A check that stopped early answers `not_found_in_checked` with `focus_resume_page` (call again with `focus_start_page=`), without the passive-DNS hint or candidates, which now come only after every page was read. Console: `otx pulse <id> focus=<x> pages=N start=N`.
- `otx_pulse` paging: `next_offset` was set to an indicator offset, so entities past the first 500 of an indicator page (mostly the URL hosts, listed last) could never be reached. **Changed parameters:** `indicator_offset` / `next_indicator_offset` now page the indicators, and `offset` / `next_offset` page the entities, as in every other tool. URL-host entities come first. Console `more` follows both.
- `asn_as_sets`: RIPE's full-text search only sees current objects, so an as-set that listed a deleted ASN in an earlier revision but no longer does was never found. New `candidates=` (console `as-sets <ASN> via=<lead>,..`): as-set names, maintainers, `ORG-` handles or a holder name (such as the IP owner ViewDNS or RIPEstat shows). Maintainers and organisations are followed to the as-sets they maintain (RIPE's exact inverse search), and those as-sets' revisions are checked for the ASN. When the aut-num is deleted, leads are tried automatically: the maintainers and registrant of the IP's own registration (origin history) or of the prefixes the ASN announced longest (RIPEstat routing history; registry maintainers skipped). Hits carry `found_via` (`lead_strength: weak` for automatic name leads), and `leads_checked` lists every lead. The origin-history wording "no as-set listed this ASN in this period" overclaimed: it now reads "no current as-set lists it (the search can't see past revisions)" plus the leads checked.

## v1.1.79

- `otx_pulse(focus=<indicator>)` (console `otx pulse <id> focus=<ip|domain> [confirm]`; research feedback): says why a `lookup` listed a pulse for an indicator. `focus_match` is `direct` (listed itself), `url_host` (the host of a listed URL) or `not_listed`: OTX also links an IP to pulses that only list hostnames which resolved to it, so `not_listed` comes with the pulse's domains and hostnames as `dns_candidates` (50 per page, `candidate_offset`). `confirm=True` runs `dns_history` on up to 10 of them and says which resolved to the IP and when (spends passive-DNS budget; off by default). All of the pulse's indicator pages are read (cached), not only the first.
- `otx_pulse`: the host of every URL indicator (IP or domain, port dropped) is now an entity too ("host of URL in OTX pulse <id>"), so an IP that appears only inside URLs is no longer missed. The pulse's `indicator_count` / `subscriber_count` were always empty (OTX's pulse detail does not return them) and are left out; `indicator_total` has the count.
- ViewDNS domain status showed only the first word of each EPP status ("client", "client"): it now keeps the whole code (`clientTransferProhibited`), drops the trailing ICANN link, joins the spaced form ("client Transfer Prohibited") and removes repeats.
- RIPEstat, deleted ASNs: when an ASN has no holder (its aut-num object was deleted, and the RIPE database keeps no versions of deleted objects), the result adds `former_holder_hints` from the RIPE database: as-sets that list it now or listed it in an earlier revision, with the dated windows of its membership and each as-set's maintainer, admin-c and organisation; networks whose import / export policy names it; and a note that the aut-num is gone. Maintainers and organisations become entities ("as-set listing AS<n>, <from>-<to>"). Past origins in an IP's origin history now show their holder, or the as-set hint for that period when they have none. New tool `asn_as_sets` (console `as-sets <ASN>`) runs the same search for any ASN. The full-text search is cached a week, as-set revisions (which never change) 30 days.
- WHOIS history pages from VirusTotal are now kept 30 days instead of one (past snapshots never change; `STEALTHOPS_WHOIS_HISTORY_TTL`, e.g. `7d`, sets another period; `fresh=True` refetches), so re-running `whois_history_bulk` over the same domains within a month costs no calls. Bulk rows show `from_cache` and `cached_at`. The cache clean-up when the web dashboard starts no longer deletes long-lived entries (WHOIS history pages, Wayback snapshots, RIPE database revisions, remembered used-up quotas) after 48 hours.

## v1.1.78

- `comove` (research feedback): names with a large A/AAAA history (about 100 rrsets or more) were reported as "no A/AAAA history". Over MCP, a `dns_history` result over 40 KB has its provider rows replaced by counts, and that also happened inside `comove`'s own query, so it had no rows to read. Tools that read a sub-query's rows themselves (`comove`, `file_lookup`, `malware_contacts`) now always get the full rows; should rows ever arrive as counts, the name says `not_parsed` instead of `no_history`.
- Console `help` is split: `help` lists the core commands (lookups, enrichment, common pivots, cases, routing), `help advanced` the pivot and investigation tools mostly driven by Claude over MCP (Shodan / Censys search, fingerprints, urlscan, Wayback versions, VirusTotal search, co-movement, registration batches...), `help <command>` one command (`help comove`, `help wh`), `help all` everything.
- Readable provider errors: an HTTP error shows the provider's own message instead of its raw JSON or HTML, plus what it means ("key rejected", "the key has no access to this", "quota used up: wait for it to reset, or add another key", "provider error or outage"); network failures say "timed out" or "could not connect" instead of an exception name (`ReadTimeout`, `ConnectionError`).
- A used-up daily or monthly quota (HTTP 429 saying so) is no longer retried on the same key three times (5.5 s of waiting per lookup); the next key is still tried.
- Faster lookups: OTX's approximate pulse search (only for indicators in 50+ pulses) took 12–20 s and now gets 5 s (it is skipped when slow); RIPEstat starts its transfer / RPKI / object-history calls as soon as the answers they need are in instead of after the slowest first-round call.
- Wayback's archived-URL list is now its own tool, `wayback_urls` (console `wb urls <domain> [n=N]`, MCP `wayback_urls`): archive.org takes 25–60 s to answer it, so as part of every lookup it usually timed out at 25 s and held up the whole lookup. Lookups keep the archive timeline (first / last capture, months, status profile; about 3 s) and say where the URL list went. On the web, the Wayback tab has a **Load archived URLs** button that fetches the list in the background and fills the tab when it arrives; in the console `wb urls` without a domain uses the last target. The list is fetched once and cached for a day; over MCP it comes in pages that fit the result size (`url_offset` / `next_url_offset`, later pages from the cache).
- A provider key that answered "quota used up" is not asked again until the quota can have reset (next UTC midnight, or the 1st of next month when the provider said "monthly"); lookups show `quota_used_up: ... not asked again until ...` at once instead of re-sending the call each time. Other keys of the same provider are still used, and a new key is tried at once. Only errors that name a period count ("usage limits for your account", "API limit exceeded", "daily limit", "monthly quota", "out of credits"): VirusTotal answers its per-minute limit with the same bare "Quota exceeded" as its daily one, so that stays a short rate limit that is retried. Console `all` / `enrich` and the web now count the calls a provider really sent against its budget (DNSDB sends several per lookup; a skipped key sends none).
- Web results: the Enrichment overview (provider flags and one line per provider) now comes right after Context instead of at the bottom of the page; the Network WHOIS contacts (handles, e-mails, phones) are folded behind a one-line summary; an HTTP headers section that wasn't fetched is one line. For an IP target, the WHOIS of the domain of its reverse-DNS name (which rarely says who holds the IP) shows domain, registrar and dates, with the whole record folded (console: `full`).
- Keys added to the Windows user environment after a terminal was opened are now picked up by the console and web too (MCP already did), shown as "Windows env" in `providers`.

## v1.1.77

- Spur wording fixed against live examples: a VPN seen at its entry server (Spur lists the exits) was called an exit; now "anonymous VPN entry server (Mullvad VPN): traffic leaves at N other IPs", with the exit IPs listed (and kept as entities). A VPN on a home line that Spur marks as not anonymous and names no provider for (home router, office VPN) now says "VPN server, not an anonymity service" with no warning colour, instead of "VPN exit". Spur marks every Tor relay, exit or not, as Tor, so its line now says "Tor node (relay or exit)"; the Tor section says which. Console, web, bulk and flags share one wording, every Spur flag carries Spur's data date, and an IP with nothing seen says "No VPN, proxy or Tor seen".
- `comove` (research feedback): a DNSDB failure (timeout, rate limit) on a name was reported as "no A/AAAA history": a DNSDB query filtered by record type echoes the filter back, and that list was taken for partial data, so the failure looked like an empty answer and the Mnemonic fallback never ran. Fixed for every typed `dns_history` query. When only the A or only the AAAA query fails, the result says which (`rrsets_error: partial: ...`). Rows now carry `status` (ok, partial, lookup_failed, no_history, not_parsed), the job lists `rerun_names`, and names are read with up to 1,000 rrsets per type (same cost) so old arrivals aren't cut. The "returned its maximum (mostly SOA churn)" warning no longer appears on type-filtered queries; they get their own warning.
- `comove` clusters: `min_shared` (default 2; console `min=`) is the number of coordinated moves a pair must share to be linked, so one name that moved with two groups years apart no longer merges them. New `pairs` table (shared moves, distinct IPs, period), clusters with their period, weakest link and `bridge_names` (names whose removal splits the cluster), and a `sensitivity` table (window × `min_shared` → clusters, largest, controls that would join) computed from data already fetched. `comove(job_id=..., window_hours=, min_shared=)` (console `comove job=<id> min=3`) re-groups a finished job without new queries.
- IP lookups no longer run DNS queries on a reverse-DNS name that isn't a public DNS name (`fileserver.local`, `router.lan`); the address section notes it instead of listing seven NXDOMAIN errors.

## v1.1.76

- Reverse CNAME search: `reverse_lookup(kind="cname")` / `record_search(type="cname")` (console `reverse cname <host>`) lists every name whose CNAME pointed at one host, with first and last seen (DNSDB). Resellers and kits sold as a service point every customer hostname at one provider host, so one query lists the customers. Platform entry hosts that every customer shares (Shopify, Wix, Squarespace, Vercel, Netlify, ...) are flagged as noise; per-customer targets are not.
- `comove` (console `comove`): did several names switch to the same new IP within hours of each other? A background job reads each name's A/AAAA history from passive DNS and reports the events (names first seen on one new IP inside `window_hours`, with the IP each came from), clusters of names joined by them, names that shared an IP without moving together, and how the control names behaved. An event is `weak` when a control moved in the same window (a hoster migration) or the IP is CDN space. On shared hosting this is account-level evidence where co-hosting alone means little.
- .ru / .su / .рф domains: the TCI registry's WHOIS (`person:` / `org:`, `taxpayer-id`, `state`, `paid-till`, `free-date`, `admin-contact`) is now read, since RDAP carries no registrant for them. "Private Person" is marked as the registry's default for individuals (not a privacy service, not a pivot); an organization is shown as a lead. Console and web WHOIS sections show it; `rdap_domain` returns `registrant` and `registry_whois`; `whois_history` reports individual ↔ organization switches. Name servers no longer carry the registry's glue IPs (VirusTotal's WHOIS history kept them, so no name server of a .ru domain was recognised).
- DNSDB results say what was queried: the scope (this name's own records, names under it, or both) and, for a host under a registered domain, that the apex needs its own lookup. Tables gain "Answered by zone" (the bailiwick, which explains NS sets that appear twice) and a Hosting column marking CDN and shared-platform IPs; counts say "N names under it (M history rows)" and whether DNSDB's row limit was reached; "Subdomain address history" is now "Record history of names under it" with the record types. New console command `pdns [name] [scope=name|subdomains|both] [types=NS,MX]`.
- Spur used more fully: VPN entry IPs (as entities tagged `anonymizer_infrastructure`), the protocols seen (OpenVPN, IPsec, ...), where the IP's clients are concentrated, the date of Spur's data, and a profile of each VPN or proxy service named (from Spur's tag metadata: category, callback proxy, no-log, size; 1 query per service, kept a week). Provider flags now include Spur's VPN / proxy / Tor exits and the proxy networks Spur saw on the IP, not only its risk tags. New `spur_tag` tool (console `spur tag <TAG>`). `providers` / `list_providers` show the Spur query balance (free status call). Spur is in the default bulk providers and the bulk CSV has a Spur column (29 columns).

## v1.1.75

- Every provider with a page for the indicator now links to it: added Shodan (domain DNS page, ASN search), ViewDNS (reverse IP, WHOIS), Spamhaus (IP check), urlscan.io (the search that ran), Tor Metrics, abuse.ch (Feodo Tracker host, URLhaus host or URL, else the ThreatFox search) and MXToolbox (SuperTool). DNSDumpster, DNSDB and Validin have no per-indicator web page (their sites search through a form), so they have no link. Enrichment results carry the queried `target`.
- StealthOps no longer rates indicators. The "Enrichment consensus" section (an overall risk built from our own rules, such as "20+ open services = high") and the per-provider `risk_level` / `risk` fields are gone. In their place, a **Provider flags** section (console, CLI, PDF, web Overview tab, MCP `lookup` `flags`, bulk CSV `Provider Flags` column, which replaces `AbuseIPDB Risk`) lists only what a provider itself says, attributed and dated: VirusTotal engine detections, AbuseIPDB confidence, GreyNoise classification, Spamhaus DROP, ThreatFox / URLhaus / Feodo Tracker, MXToolbox blocklists, curated OTX pulses, Spur risk tags, SSLBL certificates, urlscan.io verdicts, RPKI invalid, Tor exit. Evidence that can't carry a verdict on its own (sandbox samples that contacted a name, open ports, service counts, pulse counts) is shown as evidence, uncoloured, and you decide.
- Hybrid Analysis shows dated evidence instead of a verdict: for example "8 sandbox samples · 1 judged malicious by Hybrid Analysis, 2024-03-01 · 3 spam bots (recipient list) · 2 are pages of this site submitted for scanning". Spam bots (Phorpiex and the like) connect to the mail servers of every domain on their recipient list, so any organisation with real mailboxes used to turn up as "contacted by malware": the report of each malicious or suspicious sample (newest 5, one extra call each) is now read, and a run that contacted 100+ domains with mail traffic is marked as a recipient list, sorted last, left out of the families, and its hash entity noise-tagged `spam_bot_recipient_list`.
- PDF reports now include the CONTEXT section (it used to be cut off together with the consensus).

## v1.1.74

- `registration_batches`: when the VirusTotal WHOIS history has no name servers (usual for ccTLDs such as .de), the NS pair comes from passive DNS (the domain's first NS rrset), so those domains can grade as `dns_timing_batch` instead of `none`; rows say where the pair came from, and the job warns about domains with no pair from any source.
- `registration_batches`: when a name server hits the passive-DNS row limit, `pair_domain_count` is `null` (with `pair_domain_count_at_least` when the partial count is above 0) instead of a misleading 0.
- `vt_relations_sweep`: a first sweep's cost is no longer planned as one call: the plan gives `calls_needed_max` and `size_unknown_targets` until page 1 is in, each row records `calls_planned`, `estimated_minutes_*` are filled in without a per-minute limit too, and in `refuse` mode a full sweep the budget can't cover stops after page 1.
- VirusTotal usage: `list_providers` and the console `providers` line read each key's quota fresh (the endpoint is free) and show the local count (`used_local`) next to VirusTotal's (`used_account`, `read_at`, the group's day for group keys); the budget takes the larger of the two.

- MXToolbox reworked: domains get their mail servers (with network), the mail / DNS providers MXToolbox recognises, MXToolbox's DNS health problems and a blocklist check of the mail servers' IPv4 addresses; IPs get the blocklist check and reverse DNS. The blocklist check needs a paid plan: on the free plan (64 DNS lookups a day, no network lookups) it is skipped with a note instead of failing, and checks that error or time out are reported instead of reading as clean. Console and dashboard show the same verdict line ("listed on 1 of 91 blocklists", "0 problems, 1 warning"), listings with delisting links, problems and warnings; passed tests are a count. Commands that make MXToolbox connect to the target (smtp, http, ping...) are never run from enrichment. The bulk CSV has a MXToolbox column (28 columns). MXToolbox's network for IPv6 mail servers is not shown (it was wrong when checked).
- Mail authentication explains itself: short meanings next to the SPF ending and DMARC policy in the console (all terms under `full` and in PDF reports), tooltips on every line and a "What do these mean?" fold on the dashboard, `meanings` in MCP results. The posture line flags `sp=none` (subdomains without a policy).
- Mail authentication: hosted-SPF includes with macros (Valimail, Red Sift, EasyDMARC, PowerDMARC, DMARCLY) are shared services, not leads, and no longer produce a record-search suggestion that would match every customer of the service.
- Dashboard: the Cloud tenant section groups Microsoft 365 / Entra, Google, AWS and other verification tokens under headings with their details indented, like the console.
- Provider results are written for people, and the console, CLI report, PDF and dashboard now show the same thing. Each provider opens with a one-line verdict ("3 of 94 engines flag it malicious · reputation -5", "85% abuse confidence · 312 reports from 98 reporters · last 2026-12-20", "Not on ThreatFox, URLhaus or Feodo Tracker"), then a few facts with plain labels, small tables with readable headings, one line for anything cut or partly failed, a cost line for metered providers (Censys credits, Shodan search credits, Validin and SecurityTrails queries) and a link to the provider's own page. Bookkeeping fields (`calls_made`, `auth_model`, `api_mode`, key fallback details, limits...) are no longer shown as findings. Nothing is dropped from the data: MCP, `--json`, `json on`, cases and bulk still get every field, and each dashboard panel has an **All fields** fold. Console `full` lifts the row caps (and never cuts a cell) but still leaves bookkeeping out.
- Dashboard: provider tabs use the providers' names and follow the `providers` table order; the Consensus tab is now an **Overview** with one row per provider (name, verdict, risk) that links to its tab. Providers that don't score risk no longer show an "unknown" badge.
- Console pivots (`whois history`, `vtrel`, `censys history`, `file`, ...) print `Label: value` with the same labels and date format instead of raw `key=value`, and source headers use provider names.
- Dashboard: the Cloud hosting panel groups addresses per provider and explains `[by AS number]` and `[shared platform]`, like the console.
- Wayback: a connection failure was reported as "'ConnectionError' object has no attribute 'text'"; it now says what failed.

## v1.1.73

### Security

- Web dashboard: other websites can no longer drive it. Every form and script request carries a CSRF token, requests from another origin (Origin / Referer / Sec-Fetch-Site) are refused, and the personal dashboard only answers to its own address (127.0.0.1, localhost or `--host`), which stops DNS rebinding. Before, any page you visited could post a lookup to 127.0.0.1:5000 in public mode, so the target saw your own IP, or change your keys and routing mode.
- Web dashboard: a form without a routing mode keeps the configured mode instead of falling back to public, and `/query` no longer changes the routing mode, blocking or passive setting for later lookups.
- Training mode refuses to start unless `TRAINING_AUTH_USER` and `TRAINING_AUTH_PASS` are both set (empty credentials used to pass).
- Server mode never sends a stored API key back to the browser: the settings page shows `••••1234`, blank keeps the key, Clear removes it. The unused `/account` key page (it showed keys in full) is gone.
- `--web` and the console `web` command refuse a non-loopback `--host` in personal mode (no login, this machine's keys) unless `SERVER_MODE` / `TRAINING_MODE` is set or `--allow-remote-personal` is given; a remote personal dashboard shows keys masked.
- Docker / cloud: the container refuses to start without `TRAINING_MODE` or `SERVER_MODE` (the example `.env` used `CLOUD_*` variables nothing reads, so a VM set up from it ran the personal dashboard with no login). `.env.example` now uses the real variable names and lists every provider key; `deploy/gcp.sh` and `deploy/azure.sh` read `.env`, refuse personal mode, use the image's port 8000 (they pointed at 8080) and run one instance (jobs and logins live in memory). The image honours `$PORT` and keeps the key folder on the volume.
- Rate limiting behind the container's nginx sees each client again: `FORWARDED_ALLOW_IPS` sets who may send `X-Forwarded-For` (the image sets `*`; outside a container the default stays 127.0.0.1). Before, every user shared one bucket because nginx reaches the container from the Docker bridge, not 127.0.0.1.
- `update` and both installers fail closed: no `checksums.txt`, no SHA-256 line for exactly that binary, or a mismatch means nothing is installed (they used to warn and install anyway). `install.sh` matches the asset name exactly and refuses when neither `sha256sum` nor `shasum` exists.
- `keys.env` is written owner-only (folder 0700, file 0600 on Linux / macOS), atomically and as UTF-8. A failed write is reported instead of ignored, and a failed read never leads to a rewrite (it used to look like an empty file, so the next `set-key` could drop every other key). Cloud ranges, reference lists and evidence blobs use a temp file per process and thread, so two refreshes can't collide.
- Web dashboard: no third-party requests. The pages used Tailwind's Play CDN (a request to cdn.tailwindcss.com on every page view, and an outside script on a page that holds API keys); they now load a prebuilt stylesheet from the dashboard itself (`scripts/build_css.py` rebuilds it). Every response carries a Content-Security-Policy (only this origin), `Referrer-Policy: no-referrer` (provider sites you click through to never see the dashboard's address), `nosniff` and `frame-ancestors 'none'`.
- Server mode: failed sign-ins back off per client IP and per username (after 5 failures each further one doubles the wait, up to 15 minutes); the session cookie is `Secure` over HTTPS.

### Changed

- Web dashboard: a **Fetch headers** checkbox, off by default and remembered like Passive only. Header fetching is the one step the target sees, and the dashboard used to do it on every lookup while the console and CLI leave it off. Results without headers offer a **Fetch now** button.
- Web dashboard: slow work (lookups, Tor start-up, key saves) no longer blocks the server, so status polling and other pages stay responsive while a query runs.
- Server mode keeps `auth.db` next to `keys.env` like the cache and case store (`AUTH_DB_PATH` still overrides; an existing `cache/auth.db` in the working folder keeps being used).

- CLI: a file hash as the target runs the file lookup (every malware source with a key, as in the console and dashboard) instead of DNS and WHOIS for a name that doesn't exist.
- One tagline in `--help`, the console banner and the dashboard; `--help` names ASN and file-hash targets, says that `--headers` contacts the target, and lists `--allow-scans` for the MCP server. Console `help` has a Malware group and wraps long lines; README marks its console list as a selection and adds the missing commands; README and SECURITY.md describe exactly what reaches a target (header fetch, active tools, Shodan scans) and what counts as a security issue in hosted deployments.

### Development

- Tests run on GitHub Actions (Ubuntu and Windows, Python 3.12 and 3.13) on every push, and the PyPI upload waits for them. A session-wide guard refuses and reports any non-loopback connection from any thread: a background cloud-ranges refresh and the release check used to escape the per-test jail. Tests no longer write the update-check state into the user profile, and pass when run as root.
- pyflakes-clean apart from the deliberate `core_ops` / `service` re-exports.

## v1.1.72

- Tagline: "Privacy-first infrastructure-investigation workbench for threat intel and incident response".
- Console `web` works in pip / pipx installs (it started the server from a `main.py` those installs don't have, and the server died silently while the console printed its address); the console now reports a web server that stops at startup, with the reason.
- IP lookups without a PTR record say `Reverse DNS: none (no PTR record for this address)` instead of reporting `ptr_error: domain does not exist` and an address lookup error; the web panel says the same. IP reports also leave out the domain-only sections (WHOIS, DNS summary, MX, NS, TXT) unless the IP's reverse DNS name gives them something to show; NETWORK WHOIS covers the IP.

## v1.1.71

- README: a graphic of the services StealthOps works with (each company's own icon where its rules allow, names otherwise), built from the provider list by `scripts/integrations_graphic.py`; icon sources and the reasons for name-only entries in `assets/logos/SOURCES.md`.
- **PyPI:** `pipx install stealthops` (or `uvx stealthops mcp` for the MCP server); each GitHub release is published to PyPI by a GitHub Actions workflow with trusted publishing.
- Repo root tidied: the unused `tor-manifest.json` placeholder and `requirements-dev.txt` are gone (tests: `pip install -e ".[dev]"`), `docker-entrypoint.sh` moved to `deploy/`, the Docker image no longer copies the README screenshots. README images and links use full addresses so they also work on PyPI; the README says StealthOps is provided as is, without warranty.

## v1.1.70

- **Mail authentication** in every domain lookup, read as investigation leads: DMARC and TLS-RPT reporting mailboxes, SPF includes and `ip4:`/`ip6:` ranges, MTA-STS, BIMI logo URL (never fetched), a one-line spoofing posture, and an exact-record search suggestion when a DMARC or SPF record carries the operator's own values; big mail and DMARC-reporting services are tagged as noise. A subdomain without its own DMARC record shows its organizational domain's. New `email_auth` MCP tool / console `mailauth <domain> [dkim=selector,...]` adds DKIM keys for named selectors (type, size, key SHA-256). DNSSEC status (signed / validated) in the DNS section. The entities go into an open case.
- **STIX 2.1 export** of a case (`export stix`, MCP `export(format="stix")`) for MISP / OpenCTI: observables with deterministic ids, indicators for pivot- and detect-tier entities, relationships from each queried target, analyst notes; checked with the OASIS STIX validator.
- **pipx install** on any platform with Python 3.12+: `pipx install git+https://github.com/presack/StealthOps`; `update` and the update notice say `pipx upgrade stealthops` for such installs.
- **Keys:** `keys.env` now wins over environment variables in every interface (before, a variable won at startup and `keys.env` from the first prompt on); removing a key from `keys.env` falls back to the variable. `providers` shows each key's source and the variable to set for providers without one; the `set-key` wizard names the variable in every prompt and no longer skips keys that come from the environment; abuse.ch, Hybrid Analysis, Triage and the optional ipinfo / PeeringDB / Mnemonic keys can be set with `set-key` and on the web settings page.
- Null MX records (RFC 7505) show as "accepts no mail" instead of a host. Fastly-announced space outside Fastly's published list (GitHub Pages sites) is attributed as `Fastly [CDN]`; GitHub's own AS is labeled GitHub (it was "GitHub Pages", which it doesn't serve).
- `providers` lists the sources grouped by kind of intelligence (passive DNS, registration, mail, network, scanning, certificates and web history, reputation, malware, anonymity); the OTX alias `otx` is shown and abuse.ch no longer gets cut off.
- README: "What it covers" overview by kind of intelligence, provider table grouped the same way, no-key quick start, changelog moved here, intended-use note, `SECURITY.md`.

## v1.1.69

`vt_search` (console `vts`): VirusTotal Intelligence search by file content, sandbox behaviour, network contacts or imphash, with query helpers for ScreenConnect instance thumbprints and relays; `vt_file` suggests the searches for remote-access configs it finds; needs a key whose account has Intelligence search quota (refused without sending anything otherwise), with its own monthly search budget. Cloud hosting marks Akamai, Imperva and CDN77 as CDN and WordPress.com / VIP, Squarespace, Wix, GitHub Pages, GoDaddy and Bluehost as shared website platforms (co-hosted names are unrelated and noise-tagged), and adds Yandex Cloud. The web dashboard accepts a file hash and shows the side-by-side malware report.

## v1.1.68

Cloud hosting now names clouds without a published range list (Tencent, Alibaba, Huawei, DigitalOcean, Vultr, Linode, Hetzner, OVH, Contabo and more) from the AS that announces the prefix, with a GeoLite region and a leased-space caveat. `registration_batches` (console `batches`) grades which domains were registered together from the NS pair, the registrar while on it, creation and first-DNS dates and how widely the pair is shared. `vt_relations_sweep` (console `vtsweep`) keeps a relation such as `itw_urls` on disk and reports only what is new, for 1 call when nothing changed. Malware pivots tag files no source flags (`benign_common_file`, `no_detections`), list them last and keep them out of family counts; `file_lookup` says when a file looks benign; placeholder values ("Unknown", all zeros) are never suggested as pivots. `list_providers` and `tor_status` report the running and installed versions and warn when the MCP server needs a restart. Job planners read each VirusTotal key's own quota before planning (a plan could refuse on the 500/day default). The console renders lists of rows in a result one row per line.

## v1.1.67

Every query checks its IPs against the Tor Project exit and relay lists already on disk (new TOR section; no request of its own, and MCP `lookup` gains `tor`); the `tr` provider output is compact. Console: service-backed commands (a file hash, `samples`, `similar`, `reverse`, ...) show the progress spinner, hashes and URLs are never cut, results are no longer shrunk for an AI context, `full` re-shows the last such result in full, and suggested pivots print as console commands. `file_lookup` summary: VirusTotal verdict matches its own block, CVE labels listed as exploits, Hybrid Analysis environments counted; MalwareBazaar report links are no longer entities.

## v1.1.66

Malware samples ↔ infrastructure: `malware_contacts` (console `samples <target>`) lists the samples that contacted a domain, IP or URL across VirusTotal, Hybrid Analysis, Triage, ThreatFox and URLhaus; `similar_samples` (console `similar <kind> <value>`) finds siblings by imphash, icon hash, signing certificate, YARA rule, Hybrid Analysis similarity and more; `file_lookup` suggests those pivots, MalwareBazaar reports add ThreatFox C2 IOCs and URLhaus download URLs for the file, and VirusTotal file reports add IDS alerts (with destinations) and Sigma rules from its sandboxes. Azure IP ranges join the cloud hosting attribution (weekly Service Tags; Front Door marked as CDN). A file hash typed at the console (or `file <hash>`, or a hash as MCP `lookup` target) gets every malware source with a key side by side: VirusTotal, MalwareBazaar + YARAify, Hybrid Analysis and the new Triage (tria.ge) provider (`tg`, `TRIAGE_API_KEY`: samples that contacted a domain or IP; `tg <hash>` / `triage_file` with the extracted malware config). The VirusTotal budget follows each key's own quota, and the key with the most quota left is tried first. A key list inherited from a shell opened before a key was added is replaced by the fuller Windows user variable. DNSDB folds rotating HTTPS/SVCB records (ECH key changes) into one row per name; Mnemonic explains an empty answer.

## v1.1.65

Reference lists (cloud ranges, Tor exits and relays, SSL Blacklist, Feodo Tracker, Spamhaus DROP) load and refresh in the background when the console, web dashboard or MCP server starts, and are kept on disk, so a new process (including a one-shot CLI lookup) no longer downloads them again; a lookup waits only when a list has never been downloaded.

## v1.1.64

Cloud hosting for every IP: which AWS (service and region), Google Cloud, Oracle Cloud, Cloudflare or Fastly range holds it, from the providers' published lists (downloaded daily, matched locally). AWS signals for domains from DNS (SES verification token, SES mail, Route 53, AWS services behind CNAMEs with region) and an inventory of service verification tokens (Meta, Apple, Atlassian, DocuSign, ...), also in `ns_lookup`. New providers: Hybrid Analysis (`ha`, `HYBRIDANALYSIS_API_KEY`: sandbox samples that contacted a domain or IP; `ha <hash>` / `ha_file` for a sample's sandbox report), Mnemonic passive DNS (`mn`, free: used when DNSDB has no key or fails), Tor relays (`tr`, free: Tor exit and relay check). `bazaar_file` adds YARAify rule matches; server certificates in Shodan results and active fetches are checked against the abuse.ch SSL Blacklist. `stealthops new-case <folder>` starts an investigation folder with a `CLAUDE.md` for Claude Code (also a release download). `whois_history` bulk with `ns_filter` lists domains without history or with failed lookups; onion `advertised_on` prefers the exact page; ViewDNS WHOIS retries a slow answer once.

## v1.1.63

New providers: abuse.ch (`ach`: ThreatFox IOCs, URLhaus URLs and payloads, Feodo C2 list; `ABUSECH_API_KEY`), PeeringDB (`pdb`, ASN profile: network type, exchanges, data centres, organisation; optional `PEERINGDB_API_KEY`), Spamhaus DROP for IPs (was ASN only). `bazaar_file` / console `mb <hash>`: MalwareBazaar sample report. RIPEstat: RIR transfers, RPKI status, RIPE object history for IPs; upstream/downstream neighbours and transfers for ASNs. ViewDNS parsing fixes (spam blacklists, registrant, reverse-IP dates and totals); `whois_history(ns_filter=)` shows which registrar held a domain while it used given name servers. The MCP server and library now pick up a key set as a Windows user variable even when the process started before it existed.

## v1.1.62

`active_fetch` reaches v3 onion services over Tor (checksum-checked addresses, longer timeouts, one retry on a new circuit; `advertised_on` checks a saved clearnet page for the onion address); every fetched page lists the onion addresses it mentions. `whois_history` knows more privacy services and flags a registrar's own proxy address.

## v1.1.61

`whois_history` keeps the raw VirusTotal pages across upgrades (re-parsed on every read, so an upgrade never re-buys a bulk run), seeds known privacy-service values, reports `privacy_shared_values` in bulk results, and treats free-mail domains as weak.

## v1.1.60

`whois_history`: privacy-service values learned from records where the service is visible, a possible-privacy hint for unknown services, and canonical registrar names from the IANA registrar list.

## v1.1.59

`whois_history` (console `whois history`): dated WHOIS snapshots from VirusTotal collapsed into periods, with registrar transfers, re-registrations, name-server and registrant-contact changes, privacy services and the registrar at creation; `whois_history_bulk` runs it for many domains as a job and flags contact values they share.

## v1.1.58

Wayback version paging fixed (the cursor was lost at the page limit); archived challenge pages (Cloudflare, DDoS-Guard, ...) are flagged; `otx_pulse` (console `otx pulse <id>`) reads one OTX pulse and its indicators; Shodan counts appear in the result like searches.

## v1.1.57

`wayback_versions` / `wayback_snapshot` (console `wb versions|snap`): archived versions of one URL with the points where its content changed, and one capture saved to the evidence store, analysed like a live fetch and diffed against another capture; archive.org only, never the site. Remote-access configs: ScreenConnect instance keys hashed from their decoded bytes, records merged by thumbprint, with the evidence lines.

## v1.1.56

`vt_file` falls back to per-sandbox reports when the merged behaviour summary lacks a remote-access config, infers the server of MeshCentral agents, and tags sandbox background traffic as noise.

## v1.1.55

`vt_file(behaviour=true)` (console `vtfile <hash> behaviour`): the sandbox behaviour summary plus remote-access agent configuration (ScreenConnect, MeshCentral, TacticalRMM; enrollment secrets hashed).

## v1.1.54

VirusTotal passive DNS (`resolutions`, `subdomains`) in `vt_relations`, and `vt_file` (console `vtfile`): a file report with detections, names, signer, PE and installer metadata and the hosts named in it.

## v1.1.53

Wayback returns the archived URL list (address, first capture, HTTP status, type), not only the count: at most 200 URLs by default (`WAYBACK_URL_LIMIT`, up to 1000), with a 2 MB read cap and a 35 s deadline; a cut list is marked partial, and an Internet Archive outage page gives a short message. Failed or partial Wayback results are no longer cached, so a retry fetches again. Internal refactor with no behaviour change: the service, query engine, console and web dashboard are split into smaller modules; heavy libraries load on first use, so start-up is faster; a lint test catches missing imports. The Linux build runs on the WSL file system (builds on `/mnt/c` could hang), and a release stops if a built binary reports the wrong version.

## v1.1.52

WSL picks up Windows keys: inside WSL the Linux binary reads API keys kept as Windows user environment variables (through `reg.exe`), so every distro sees them without copies in `~/.bashrc`. Order: shell environment, then `keys.env`, then Windows; only StealthOps' own variable names are read; long-running processes (MCP server) see Windows changes within 30 s; `providers` labels the source; `STEALTHOPS_WINDOWS_KEYS=off` disables it. The Windows installer now links `stealthops` in every WSL distro, not only the default one.

## v1.1.51

Tor circuits per process: every StealthOps process (console, MCP server, CLI run, web) sends its own random SOCKS username, so Tor gives it circuits of its own and it shares exits with nothing else. Console `tor new` (new circuits for this console, old -> new exit) and `tor new all` (Tor NEWNYM via the local control port, for every program on that Tor). MCP `tor_new_circuit` and `new_circuit: true` on `active_fetch` / `asset_hash` (a one-off circuit for that call); active results report `exit_ip` and `exit_checked_at`, and a timeout suggests retrying on another exit. Library: `tor_new_circuit()`, `tor_new_identity()`; `TorEngine.new_circuit()`, `newnym()` / `new_identity()`, `proxy_url_for(key)`.

## v1.1.50

Shodan on-demand scans: `shodan scan <ip|domain> [wait]` in the console (shows the IPs, the scan credits it costs and what the account has left, then asks), `shodan_scan` / `shodan_scan_status` MCP tools behind the new `--allow-scans` flag (also offered by `mcp setup`; dry run by default), and `StealthService(allow_scans=True)` for scripts. Shodan's scanners contact the target, never this machine; the results become public in Shodan. One public IP, or a domain's A records (at most 4 by default, `STEALTHOPS_SHODAN_SCAN_MAX_IPS`; CDN edges skipped); private, reserved and documentation addresses, CIDR ranges and lists are refused before anything is sent. Refused in passive-only mode. New `shodan_scan` budget that follows the account's scan credits; the key with the most scan credits goes first, the next key on a refusal. Results show the services Shodan now reports (ports, products, titles, certificates, CVEs), marking banners collected by this scan, and feed an open case. `providers` shows each Shodan key's plan, query and scan credits. README changelog order fixed.

## v1.1.49

Console: Enter on an empty prompt shows `status`; Ctrl-L clears the screen in Windows consoles too; the status shows the Tor exit IP and how many enrichment providers are ready; `providers` explains how to add keys (set-key, keys.env path, environment variable names). RIPEstat now covers IPs: registered networks, abuse contact, route objects with dates, origin-AS history, GeoLite country, and a possible-leased-space flag with its reasons. Censys: `fields=[...]` values are returned with each search hit (v1.1.48 dropped them); SSH host key and HASSH in host and search results, and a host-key change splits history spans.

## v1.1.48

Web: **All applicable providers** is the default (the provider boxes gray out until you untick it); free providers always run; the box reads "Domain, URL, IP, or ASN"; ASN results show the RDAP autnum record; failed header fetches get a **Retry** link; provider report pages are links. crt.sh is now an enrichment provider (`crt`), so it runs with the other free providers. Enrichment providers run in parallel (a domain with every provider is several times faster). BGPView shut down and was removed; RIPEstat supplies the bulk `IPv4 Prefixes` column and waits longer for large networks. Censys: search hits carry matched-service detail (title, body hash, asset URLs, resource hashes), `fields` passthrough, history spans split on changed asset URLs and count distinct bodies, `censys_credits()`. Domain WHOIS summary aligns the registrar under the domain. Fixed: restarting after `update` in the console crashed the Windows build.

## v1.1.47

Censys rebuilt on the Platform API. Your organization ID is a setting (`set-key censys_org <uuid>`, wizard, web settings, CLI `--set-key`, or `CENSYS_ORGANIZATION_ID`; validated as a UUID): without it Censys treats a paid token as free. IP lookups now show software, titles, server, certificate and favicon hash per service, hostnames resolving to the IP, and CVEs with KEV/EPSS; domains and URLs are supported (web properties, certificates and hosts carrying the name, subdomains, look-alike hostnames kept apart). New `censys history <ip> [days=N] [pages=N]` (per-port spans, forward/reverse DNS over time, changes) and `censys search|count <query> [by=<field>]` in the console, as MCP tools and library methods. The org credit balance caps the Censys budget (`providers` / `list_providers` show it); up to 3 Censys requests run at once with retries on "too many active requests" and timeouts. History tables (Censys and Shodan per-port spans) now render in the console.

## v1.1.46

Shodan works on domains: one search credit per lookup (counted against the Shodan search budget; free counts only once it is spent) lists the hosts for `hostname:<domain>` grouped by IP, possible origin servers first and CDN edges last (including Akamai edge servers in ISP address space, recognized from the banner), with ports, titles, software, CVEs, non-web services and subdomains, plus a free count of hosts serving the domain's certificate under another name. Console `mcp` / `mcp setup` / `mcp test` / `mcp remove` for MCP registration. The banner's new "Target Contact" line shows passive and header state together. No more python-whois socket errors printed over the spinner (TLDs such as .dev have no port-43 server), and no cache-migration notice.

## v1.1.45

library scripts can no longer contact a target by accident: `active_fetch` / `asset_hash` need `StealthService(allow_active=True)` (the MCP server passes `--allow-active`). UTF-8 pages served without a charset are no longer garbled (charset from header, `<meta>`, UTF-8 check or detection; `encoding` reported; urlscan bodies too). `dns_history(subdomain_limit=)` with `subdomain_limit_hit`; DNSDB timeouts retried once (including read timeouts during the download, which `requests` reports as connection errors), then a top-level partial warning. `asset_hash(copy_to=)` read-only copies; `user_agent` per call; `evidence_list(tag_prefix=)`.

## v1.1.44

`dns_history` no longer loses records near the domain itself: SOA churn (often most of a domain's rrsets) used to fill the 25-row limit before being dropped, hiding NS/MX/TXT/AAAA history; now it is dropped first and counted in `dropped`, with `scope`, `rrset_limit` and `rrtype` (a real typed query) and a warning when rows were cut. Passive DNS `rdata` is a list (multi-address rows now give an entity per address). Every DNSDB HTTP query is counted, not one per lookup. Library mode: no automatic summary of large `lookup`/`dns_history` results; bulk rows list their own entities and shared entities keep every target. `active_fetch`: `follow_redirects`, `verify_tls` with the certificate as evidence, `error_class`, `evidence_tag`; Shodan history spans carry `port`/`transport`.

## v1.1.43

Strict mode no longer reports Tor as unavailable while it works: one slow or refused request through Tor used to mark Tor down for every lookup running alongside it (DNS, RDAP, tenant, Tranco). The circuit check now runs once for all of them and is retried before Tor counts as down; a failed request stays that request's own error; the message says why. Library use: `from stealthops import StealthService`, `max_result_bytes=None` for whole results, `STABLE_METHODS`; Shodan matches and history spans carry `html_assets` (search banners are requested unminified so the page HTML is there), `include_html`; Shodan keys ordered by query credits with 403 fallback, plans per key in `list_providers`, the search budget follows the account; key sources shown and Windows user-level keys picked up while running; urlscan pages cut to whole rows with a cursor that reaches the rest (bulk rows likewise); `urlscan_result(body=False, requests_limit=..)` and every response hash in `hashes`; one cache file for every entry point.

## v1.1.42

the console prompt shows the routing mode (color-coded, plus passive and the open case); the banner's "Block Non-TOR" line became "If Tor Fails", which says what happens in the current mode; console lookups take enrichment from the per-provider cache (a provider error is never replayed from cache; cached results follow the current `enrich` setting); `mode strict` (and `--mode strict`) now blocks the direct fallback when Tor is down (`block off` / `--no-block-non-tor` re-allow it); `fp` console command for fingerprint searches; `--providers` output can be piped or redirected on Windows.

## v1.1.41

internal refactor, no behaviour change: the code now lives in the `stealthops/` package (`python main.py` still works, `python -m stealthops` too) and the tests are grouped by feature.

## v1.1.40

README rewrite (overview, budgets and caching, current Tor behaviour) and new screenshots (`scripts/screenshots.py` regenerates them); certificate e-mail SANs are e-mail entities; the enrichment consensus says "unknown" when nothing could be scored; `--web --mode` is honoured.

## v1.1.39

console case store (`case open|show|tag|add|list|close`, `export`) that records every lookup and pivot while a case is open, and `baseline`; web UI **Passive only** switch and a Context panel (Tranco popularity, noise checks).

## v1.1.38

console pivot commands (`reverse`, `record`, `ct`, `shodan history|count|search`, `urlscan search|result`, `more`) on the same service layer as MCP; a CONTEXT section in the report (Tranco popularity, known noise, CDN/shared infrastructure, wildcard DNS, benign scanners); Tranco popularity is now part of every domain lookup (free, routed like the tenant lookups).

## v1.1.37

provider budgets enforced in every mode (console, CLI, web, bulk), shown under `providers`; the CLI reuses the 6-hour result cache (`--no-cache`); `stealthops --bulk FILE`; clean `--json` output.

## v1.1.36

the console opens at once while Tor downloads or starts in the background (the banner shows the progress and a notice says when it's ready); `headers on` reports whether Tor is up, and `headers` fetches the last target's headers on demand; header fetches in stealth/strict never fall back to a direct connection (the request isn't sent if Tor is down). MCP fixes from the research-instance retest: favicon hashes only from real images, shared-host and mass-issued-certificate results tagged as noise, `first_seen_after` and a `complete` flag for busy NS pairs, a query count and cap for `baseline_check`, oversized results shrunk to about 40 KB, a repeating-key XOR decoder, cleaner bulk ASN/country values, Shodan span and generic-title fixes, a known-noise list that reloads when edited, and export defanging in relations and notes.

## v1.1.35

local case store with tiers and `export` (JSON/CSV), `baseline_check`, `ct_search` (crt.sh), Tranco popularity in domain lookups; IP ASN via RIPEstat before port-43 WHOIS (faster, fills gaps); the web home page no longer fetches the Tor download index on every load.

## v1.1.34

`urlscan_result` MCP tool with a safe static decoder (`decode.py`: base64/atob, fromCharCode, escape runs, XOR arrays, single-byte XOR); decoded indicators are marked `extracted_from: decoded_inline_payload`.

## v1.1.33

`bulk_lookup` / `bulk_status` MCP tools: bulk triage with an up-front budget plan, background jobs, per-target rows, shared networks and cross-target entities.

## v1.1.32

`shodan_search`, `shodan_history`, `fingerprint_search` MCP tools; Shodan-compatible favicon/title/HTML hashes in `active_fetch` and `asset_hash` results; Shodan search credits budgeted (default 100/month).

## v1.1.31

`reverse_lookup` (NS/NS-pair, MX, WHOIS) and `record_search` (TXT verification tokens, exact and variants) MCP tools, with noise warnings for shared hosts and refusal of per-domain privacy values.

## v1.1.30

known-noise list (`noise: known_junk_domain`, bundled + your own `known_noise.txt`); `evidence_list` / `evidence_get` MCP tools; `route.registry_via_tor` (accurate for cached results); `urlscan_search(distinct=...)` groups repeat scans.

## v1.1.29

`vt_relations` (VirusTotal file/infrastructure relationships) and opt-in `vt_download` (`--allow-downloads`) into the evidence store; console `vtrel` / `vtdl`.

## v1.1.28

AbuseIPDB comment grouping fixes (timestamps, schemeless reporter-tool URLs, UFW host names); privacy services named in `rdap_domain` (Porkbun, Domains By Proxy, Tucows, NameSilo, Dynadot, ...) with `contact_forms` and `redacted_for_privacy`; wildcard flag is `null` when no subdomain/passive-DNS provider ran; urlscan zero-hit tracker guidance and 10,000 count-ceiling warning.

## v1.1.27

OTX overhaul (50-pulse cap, curated vs aggregator pulses, pulse entities, `otx_*` geo); urlscan tracker-ID search via `filename:`.
