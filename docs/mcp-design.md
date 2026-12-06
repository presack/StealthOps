# StealthOps MCP server: design note

Status: Phase 1 released in v1.1.22. Phases 2-3 (service layer, budgets, MCP C1) plus the first field-test fixes ship in v1.1.23 (2026-12-05). v1.1.24 adds `urlscan_search`, tracker/contact extraction and AbuseIPDB report comments. v1.1.25: evidence files + page flags. v1.1.26: noise detection (F) + research-instance retest fixes. v1.1.27: OTX overhaul + urlscan tracker-ID search. v1.1.28: retest follow-ups (comments, privacy services, wildcard tri-state). v1.1.29: VirusTotal relationships + opt-in sample download. v1.1.30: known-noise list, evidence access, registry route, urlscan distinct. v1.1.31: reverse_lookup + record_search. v1.1.32: Shodan search/history + fingerprints. v1.1.33: bulk_lookup. v1.1.34: urlscan_result + static decoder. v1.1.35: case store, export, baseline_check, ct_search, Tranco. v1.1.36: console Tor UX + retest fixes. Next, wildcard/CDN noise detection, the remaining C2 tools, the case store.

Implementation notes that differ from the draft:
- MCP SDK 2.x renamed FastMCP to `MCPServer` (`mcp.server.mcpserver`); the server targets that API.
- The SDK diverts stray stdout writes to stderr itself, so no extra redirection was needed (a stdio subprocess test covers it).
- `ns_lookup` and `tor_status` are available without `--allow-active` (Tor-only, no target contact by us); only `active_fetch` / `asset_hash` are gated.
- Tor is not warmed up at server start unless `--allow-active` is set (no unrequested traffic); otherwise it starts on the first Tor tool call.
- urlscan has no default budget (its limits weren't confirmed); it is counted, and limits can be set with STEALTHOPS_BUDGET_URLSCAN.
Source: research-instance prompt, adjusted after a review against v1.1.21.

## Goals

1. Let any MCP client (Claude Code, Claude Desktop, others) use StealthOps for infrastructure research.
2. Enforce the privacy rules in code, not in notes:
   - active traffic is Tor-only and never falls back to direct;
   - lookups are passive by default.
3. Return structured, stable results instead of text an agent has to parse.
4. Leave the CLI, console, web, bulk and PDF behaviour unchanged.

## Decisions (agreed 2026-12-05)

| # | Decision |
|---|---|
| D1 | **Active tools are off by default.** The server only registers them when it is launched with `stealthops mcp --allow-active`. Client approval prompts are a second layer, not the safeguard: MCP annotations are hints a client may ignore or auto-approve. |
| D2 | **Hard per-provider budgets** (per day and per minute) are enforced in the MCP path. Defaults follow the free tiers and can be overridden. The CLI, console and web count usage in the same ledger but are never blocked. |
| D3 | **The MCP SDK is bundled into the PyInstaller binary.** It is a normal dependency, not an optional extra. StealthOps is not a pip package, so the binary is the main distribution. Most of the SDK's dependencies (pydantic, starlette, anyio, uvicorn) are already bundled. Source installs without the SDK get an install hint from `stealthops mcp`. |
| D4 | **The prompt's Phase C is split.** C1 exposes existing capabilities. C2 adds new provider endpoints one at a time. |

## Traffic classes

Every collector and provider gets one class. Routing categories from v1.1.21 stay; the classes are a user-facing layer over them.

| Class | Meaning | Members today |
|---|---|---|
| `passive-third-party` | Queries a third party only; the target can't observe it | All enrichment providers, RDAP / WHOIS, Microsoft cloud-tenant endpoints |
| `resolver` | Queries a public resolver (DoH). The target's authoritative nameserver is still asked, so a fresh domain's operator can see that *someone* looked (not who) | `dns_lookup`, MX, PTR, tenant DKIM / autodiscover CNAME lookups, the header SSRF pre-check |
| `active-target` | Sends traffic to the target or its infrastructure | Header fetch; MCP `active_fetch` and `asset_hash` |

`passive_only=True` (CLI `--passive-only`, and the MCP default) skips everything outside `passive-third-party`. Live DNS is skipped; history comes from DNSDB / Validin instead.

## Safety model

| Rule | Enforcement |
|---|---|
| Active traffic is Tor-only with no fallback | The MCP engine is built with `block_non_tor=True`, and active MCP tools call a separate `tor_get()` that refuses to run without a verified circuit. The circuit check can be reused for at most **60 s** in the MCP path (300 s elsewhere). If Tor is down: `{"error": "tor_unavailable", "sent": false}` and zero requests. No parameter can change this. |
| Active tools are GET-only | One request per call. No forms, cookies, auth or POSTs. Redirects are followed through Tor up to a small limit. Bodies are capped (`max_bytes`, assets at 20 MB, truncation detected), kept in memory only and never written to disk. |
| Proxy can't be bypassed | Tor-routed sessions use `trust_env=False` and an explicit `socks5h` proxy, in **all modes**. Current `requests` already prefers explicit proxies, so this is hardening, not a fix. |
| API keys never appear in output | A central `redact()` step runs on every provider result and error string, plus a logging filter. **This also fixes a leak that exists today:** Shodan, ViewDNS, MXToolbox and ipinfo send the key as a URL parameter, `requests` puts the URL in connection-error messages, and `manager.py` stores `str(exc)` as the provider error, so a key can reach the CLI or a PDF. The fix applies to all modes. |
| Local only | stdio transport only. No listener, no telemetry. Outbound calls go only to the providers a tool uses, and through Tor for active tools. |
| Nothing on stdout but MCP | The server uses the service layer, which never prints, and redirects `sys.stdout` to stderr for the whole process. The Tor status callback logs to stderr. |
| No public scans | MCP forces `URLSCAN_SUBMIT_ON_MISS` off whatever the environment says. Scan submission isn't exposed in C1. If it's added later, it needs an explicit argument and private visibility only. |
| Data leaves the machine | Tool results go to the AI provider. This is stated in the README, the methodology resource and the server's `instructions` field. |

## Budgets

- **Storage:** a ledger table in the existing cache SQLite (`provider_usage`: provider, day, minute bucket, calls), shared across processes.
- **Enforcement:** MCP checks the budget *before* a call. If it's exhausted it returns `{"error": "budget_exhausted", "provider": ..., "resets_at": ...}`.
- **Defaults** (overridable with `STEALTHOPS_BUDGET_<PROVIDER>=day[/minute]` in `keys.env`):

| Provider | Default |
|---|---|
| Validin | 10/day (Community tier) |
| VirusTotal | 500/day, 4/minute |
| Shodan | host lookups uncapped; searches 100/month and must be opted into per call |
| urlscan | follows its published per-day search limits |
| Others | uncapped by default, still counted |

- **Visibility:** every result's `quota` block shows calls used and remaining, plus what the provider reports where available (Shodan `api-info`, AbuseIPDB headers).
- **Opt-in providers** (Validin) still only run when named explicitly.

## Result shape (`schema_version: 1`)

```json
{
  "schema_version": 1,
  "tool": "lookup",
  "target": "example.com", "target_type": "domain", "defanged": false,
  "route": {"mode": "stealth", "passive_only": true, "tor_verified": null, "fallback_used": false},
  "results": {
    "<provider>": {"ok": true, "class": "passive-third-party", "cached_at": null, "data": {}, "error": null}
  },
  "entities": [{"type": "ip", "value": "203.0.113.7", "source": "dnsdb", "first_seen": "...", "last_seen": "...", "link": "..."}],
  "warnings": [], "truncated": false, "next_offset": null,
  "quota": {"<provider>": {"used_today": 3, "limit_today": 10}},
  "generated_at": "2026-12-05T17:00:00Z"
}
```

- **`entities`** is the bridge to the future case store: each observation carries its provenance (source, first/last seen, link).
- **Size guard:** lists are capped (default 50) with `truncated` and `next_offset` set. `defang=true` rewrites indicator fields.

## Phases and files

### Phase 1: hardening (benefits every mode; no behaviour change apart from the leak fix)
| File | Change |
|---|---|
| `utils.py` | `redact(text, secrets)` plus secret collection from the key store and environment |
| `enrichment/manager.py` | Redact provider results and errors (lines ~423 and ~510); add `traffic_class` to `ProviderSpec`; budget hook (count everywhere, enforce only if asked) |
| `core_ops.py` | Merge the five fallback paths into one `_route_request(category, ...)` helper; `trust_env=False` Tor sessions; `QueryConfig.passive_only`; collector → class table |
| `main.py` / `console.py` | `--passive-only` flag; class column in `--providers` / `providers` |
| `requirements-dev.txt` (new), `tests/` | pytest; tests for redaction (fake keys planted in errors, then grep the output), no-fallback, and passive-only (mocked `requests`, asserting which hosts were contacted) |

### Phase 2: service layer
| File | Change |
|---|---|
| `service.py` (new) | Never prints. `lookup()`, `rdap_domain()`, `dns_history()`, `ns_lookup()`, `tor_status()`, `active_fetch()`, `asset_hash()` return the result shape above. Builds a fresh engine per call, so the MCP server's concurrent calls are safe. |
| `budget.py` (new) | SQLite ledger, defaults, `check()` / `record()` |
| `tor_engine.py` | `verify_circuit(max_age=...)`; `exit_ip` from the check response |

### Phase 3: MCP server (C1)
| File | Change |
|---|---|
| `mcp_server.py` (new) | FastMCP over stdio (API checked against the installed SDK version). Tools below; `--allow-active` flag; server `instructions` field; stdout → stderr |
| `resources/methodology.md` (new) | Investigation playbook resource `stealthops://methodology` |
| `main.py` | `stealthops mcp [--allow-active]` dispatched before the existing argument parsing; install hint if the SDK is missing |
| `requirements.txt`, `StealthOps.spec` | Add `mcp`; hidden imports; bundle `resources/` |
| `tests/` | MCP safety tests (below) |

### Phase 4: docs and release
README section "Using StealthOps with AI assistants (MCP)", CLAUDE.md, version bump and release. A Claude Code plugin layout is optional; ask first.

### Phase 5: C2 provider tools (one release each), then the case store

## MCP tools

### C1 (existing capabilities)
| Tool | Class | Notes |
|---|---|---|
| `lookup(target, providers?, defang?, offset?)` | passive-third-party | Enrichment-only semantics; Validin only if named |
| `list_providers()` | none | Class, key configured (yes/no, never the value), budget state |
| `rdap_domain(domain)` | passive-third-party | Existing registry RDAP (IANA lookup table) plus the registrar referral; check whether `.de` is already covered before adding a DENIC special case |
| `dns_history(name, rrtype?, limit?)` | passive-third-party | DNSDB (v2, including subdomain IP history) and Validin if named |
| `ns_lookup(domain, types?)` | resolver | DoH **through Tor**; flags a Cloudflare NS pair |
| `tor_status()` | none | Fresh circuit check, exit IP, age |
| `active_fetch(url, max_bytes?, include_body?)` | active-target | Only with `--allow-active`. Status, headers subset, title, body SHA256, asset URLs; the Tor challenge-page flag carries over |
| `asset_hash(url)` | active-target | Only with `--allow-active`. SHA256 and size, 20 MB cap |

Resources: `stealthops://methodology`. Prompt: `investigate_target` (passive enrichment → history → pivots → active checks only with approval).

### C2 (new provider endpoints). Proposed order, to confirm with the research instance
1. **`shodan_host(ip, history=true)`:** banner history per IP. Uses an endpoint we already call (with `history=true`), so it's the cheapest, and it's high value for spotting infrastructure changes over time.
2. **`urlscan_result(uuid)`:** resource list with per-resource SHA256. It's the prerequisite for hash pivots.
3. **`fingerprint_search(kind, value, since_days?)`:** Shodan `http.title_hash` / `http.html_hash`, URLScan `hash:` / `filename:` / `page.title:`. Costs search credits, so it is subject to the budget. Uses Shodan's `dd/mm/yyyy` date format, which needs verifying live.
4. **`vt_relations(target, relation)`:** VirusTotal relationships. The most rate-limited, with the 4/minute free tier.

## Safety tests (required before release)
1. **Active tools when Tor is down:** with Tor mocked as down, active tools return `tor_unavailable` and the mocked `requests` / socket layer records **zero** calls.
2. **Redaction:** plant fake keys, force provider errors (connection errors with keyed URLs, HTTP 4xx bodies), and run every tool and the CLI JSON. The output and logs must contain no key.
3. **Passive tools never contact the target:** run with requests mocked and confirm the target's hostname or IP never appears in a requested host.
4. **Server startup:** the server starts over stdio and lists its tools, with the active tools present only when `--allow-active` is set; `stealthops mcp` prints an install hint when the SDK is missing.
5. **Behaviour unchanged:** before/after runs of `stealthops example.com`, `--enrich vt --json`, and `bulk` match, apart from timestamps.

## Field-test fixes (v1.1.23)

From the first live investigation:

- **Output size:** lists inside provider `data` are capped at 10 (`RESULT_LIST_CAP`); `entities` is complete and paged; pages with `offset > 0` return entities only (providers come from cache). `summary=true`, automatic above 40 KB. SOA/HINFO rows dropped from passive-DNS lists (`collapsed_rrtypes`).
- **Honesty about gaps:** providers that don't run are listed once in `skipped` (`missing_api_key`, `unsupported_target_type:…`, `not_passive`); `*_error` sub-call failures go to `partial_errors` and `warnings`; `list_providers` has `in_default_lookup` with the reason.
- **Entities:** merged per (type, value, source) with a `relations` list; `relation` keeps the first for compatibility.
- **Providers:** GreyNoise community 404 = "not observed" (valid negative); ViewDNS `spamdblookup` takes `ip=` and is IP-only; Spur `organization` renamed `whois_organization` (block WHOIS name, often a customer reassignment).
- **Rate safety (manager, so CLI/bulk benefit too):** per-provider concurrency caps (`PROVIDER_CONCURRENCY`, Censys/Shodan/SecurityTrails/Validin 1, VT/DNSDB 2) and two retries on HTTP 429; the service also waits up to 20 s for a per-minute budget window instead of failing a burst.
- **Registrable domains:** bundled Public Suffix List (`psl.py`, `resources/public_suffix_list.dat`, private section included, refreshed at release time, never fetched at runtime). CentralNic zones (`com.de`, `us.com`, ...) go to `rdap.centralnic.com/<zone>/`; port 43 is skipped for them (the TLD server answers for the parent zone). A registry answer for a different name is discarded with `registration_scope_warning`; platform subdomains (`*.github.io`) get the same warning.
- **`rdap_domain` schema:** ISO dates (placeholders dropped, disagreeing values kept in `*_values`), status tokens, sorted lower-case nameservers, `emails` always a list, `privacy_proxy` (Withheld for Privacy ID, per domain), socket noise moved from `raw_whois` to `warnings`.

## v1.1.24

- `urlscan_search(query, limit, cursor)`: urlscan search API only (GET, never submits), cached under `urlscan:search`, counted against the `urlscan` budget, key rotation on 401/403/429. urlscan's `has_more` is unreliable, so a full page with a larger `total` also yields `next_cursor` (the last row's `sort`, passed back as `search_after`).
- `extract.py` (zero imports): `find_trackers` / `find_contacts` / `find_indicators`. `active_fetch` returns `trackers` and `contacts`; entities types `tracker` and `contact` (with `kind`). Planned reuse: `urlscan_result` DOM.
- AbuseIPDB: the verbose check's `reports` (newest ~100) are digested into `reports`, `report_comments` (distinct, with `times_reported`), `category_counts` (+ `category_counts_basis`), `reporter_countries`; comment IPs/URLs/e-mails become entities ("mentioned in abuse report comment"). Bulk CSV gains `AbuseIPDB Categories` (27 columns).

## v1.1.25 (roadmap E)

- `evidence.py`: root = `STEALTHOPS_EVIDENCE_DIR` or `<keystore dir>/evidence`. `blobs/<sha[:2]>/<sha>.bin` (content-addressed, written once, Zone.Identifier ZoneId=3 on Windows, then read-only), `records/<date>/<time>Z_<host>_<sha12>.json` (requested/final URL, status, redirects, headers with Set-Cookie values omitted, title, flags, trackers, contacts, Tor exit IP), `index.jsonl`. Nothing reads or executes saved files. A save failure is a warning; the fetch result still returns.
- `active_fetch(save_evidence=True)`; `asset_hash(save_evidence=False)` (assets can be malware).
- `extract.page_flags`: `obfuscated_inline_script` + `obfuscation_signals` (inline scripts only: long base64, eval/Function/document.write of decoded data, `_0x` identifiers, fromCharCode runs, dense `\x`/`\u` escapes, p,a,c,k,e,d packer); `noscript_decoy_suspected` + `noscript_signals` (meta refresh in `<noscript>`, or 200+ chars of `<noscript>` text with under 100 chars elsewhere). Both also go to `warnings`.

## v1.1.26 (roadmap F: noise)

- `noise.py` (zero imports, no network): `assess(target, type, results)` → `noise` block; `tag_entities()` adds `noise` to affected entities and sorts them last.
- Wildcard (domains): `*.` rrname in passive DNS (alone sufficient), or ≥2 of: subdomain count at a provider cap (`PROVIDER_LIST_CAPS`, or a round thousand ≥1000), ≥3 random/probe labels (or ≥20% of labels; entropy ≥3.3 with <25% vowels, or `notexist*`-style probes), ≥80% of ≥10 subdomains sharing one A/AAAA set. Tags: subdomain A/AAAA entities (not the apex's) and random-label names.
- Shared infrastructure (IPs): `CDN_ASNS` (CDNs only) or CDN names in the ASN owner (CloudFront/Azure Front Door share ASNs with dedicated hosts, so name-only), Cloudflare's published ranges as the no-ASN fallback, or ≥200 co-hosted domains. Cloud/VPS ASNs are deliberately excluded. Tags co-hosted/reverse-IP domains; IP entities in CDN space get `noise: cdn_ip` + `platform`.

## v1.1.26 retest fixes

- **Cache versioning:** `cache._cache_key` includes `__version__` + `CACHE_SCHEMA` (bump the latter to invalidate between releases), except `validin:` scopes (raw-ish data, 10/day quota). `rdap_domain(fresh)`; a cached registration record whose `domain` differs from today's PSL registrable domain is refetched. Provider data whose `domain_name`/`apex_domain` is the parent zone of the registrable domain gets `registration_scope_warning` (entry + warnings).
- **Partial providers:** a provider error with list data is `ok: true, partial: true` with `partial_errors.error`; `entities.extract` no longer drops payloads that carry `error`. ViewDNS domain WHOIS failure is `partial_whois_error`, and `error` only when no sub-call returned data.
- **Benign scanners:** GreyNoise `classification: benign` → risk low; `noise.known_benign_scanner` (+ reason) and a warning.
- **AbuseIPDB:** comments grouped by `comment_pattern()` (IPs/times/numbers/reporter-tool URLs replaced), sorted by `times_reported`; reporter-tool URLs from comments tagged `noise=reporter_tool`.

## v1.1.27

- **OTX** (`otx.py` rewritten): `/general` caps pulses at 50 (`count` = 50 even with `limit`), so `pulse_count_capped` + `pulse_count_display: "50+"`, plus one `/search/pulses` call for `pulse_search_hits` (full-text, approximate). Pulses deduped by name (`copies`), ranked curated → non-aggregator → subscribers; each carries id, link, author, dates, TLP, adversary, malware families, ATT&CK IDs, tags, counts, `curated`, `aggregator`. `pulse_authors` / `distinct_authors` expose author concentration. `related_adversaries` / `related_malware_families`, `validation`, `false_positive_reports`. Risk: reputation < 0 → high; any curated pulse → medium; else low + `risk_note`. Geo renamed `otx_*`; `noise.geo_disagreement` when OTX's ASN differs from other providers. Timeout (6, 20) with one retry. Entities type `pulse` (aggregators tagged `noise=aggregator_pulse`).
- **urlscan tracker IDs** (verified live): bare IDs, quoted IDs, `page.url:` and `hash:` find nothing; `text.content` / `request.url` are paid-plan fields (403); `filename:"js?id=G-…"` / `filename:"gtm.js?id=GTM-…"` work. `extract.urlscan_tracker_query()` maps IDs to queries; trackers carry `urlscan_query`; `urlscan_search` rewrites bare G-/AW-/GTM- IDs (`query_rewritten_from`) and warns on zero-hit tracker-shaped queries.

## v1.1.28

- **AbuseIPDB comment patterns**: the IPv6 branch of the IP regex matched clock times (`19:42:22` → `<time> <ip>`) and ran before the time regex. Now full timestamps (ISO, `YYYY-MM-DD HH:MM:SS`, fraction, `Z`/`UTC`/offset, bare clock times) are replaced first; IPv6 needs a hex letter or `::`; `::ffff:` IPv4-mapped handled. Schemeless reporter-tool URLs (`github.com/sefinek/...`) → `<reporter-tool>`. "Blocked/Dropped/Banned … on <host> [" → `<host>`, so UFW reports from different reporter hosts merge.
- **Privacy services** (`service._PRIVACY_SERVICES`): Withheld for Privacy (per-domain ID), Private by Design (Porkbun; contact web form, no handle), Domains By Proxy, Contact Privacy Inc. (Tucows; "Customer NNN" handle, scope unverified), PrivacyGuardian.org (NameSilo; `pw-<hex>@` handle, scope unverified), Domain Protection Services, Super Privacy Service, Perfect Privacy, PrivacyProtect, Identity Protection Service, generic "whois privacy". `privacy_proxy` gains `id_scope` and `contact_form`; record gains `contact_forms` (URLs from contact e-mail fields) and `redacted_for_privacy` (GDPR redaction, not a proxy). Service names carry the registrar ("Withheld for Privacy (Namecheap)").
- **Wildcard tri-state**: `wildcard_dns_suspected` is `null` with `wildcard_basis: "no passive-DNS/subdomain provider in this lookup"` when no provider returned subdomain / rrset / scan lists; otherwise `wildcard_basis` lists the providers examined.
- **urlscan**: zero hits after a tracker rewrite warn about GA4-via-GTM (search the GTM- ID) and suggest `hash:` / `page.title:` / `domain:` pivots; unrewritable tracker shapes (UA-, Meta pixel) get the same alternatives; `total == 10000` is flagged as urlscan's count ceiling.
- **Docs**: methodology notes that MCP clients may cache tool schemas until reconnect.

## v1.1.29

- **`vt_relations`** (passive, VT only): `virustotal.relations()` → `/api/v3/{domains|ip_addresses|files}/{id}/{relationship}`. Domain/IP: `communicating_files`, `downloaded_files`, `referrer_files` (default all). Hash (MD5/SHA-1/SHA-256): `contacted_domains`, `contacted_ips`, `itw_urls` (default), `contacted_urls`, `itw_domains`, `execution_parents`, `dropped_files` (premium/GTI; a 403 says so). Items normalized per object type (file: sha256, name, type, size, detections "m/total", threat label, first submission, `downloadable`, GUI link). `total` = `meta.count`, `next_cursor` = `meta.cursor`; paging needs one relationship. Cache scope `vt:relations`; each relationship is one VT call against the `virustotal` budget (default 4/minute: a premium key should raise `STEALTHOPS_BUDGET_VIRUSTOTAL`; the budget-exhausted warning says how). Entities: hash/domain/ip/url with the relationship's human relation.
- **`vt_download`** (MCP only with `--allow-downloads`, separate from `--allow-active` because it never touches the target): `/files/{hash}/download_url` → short-lived signed GCS URL (an access token: never returned, logged or put in errors; transport errors report the exception type only) → streamed with a byte cap (default 32 MB, max 128 MB) through a session with `trust_env=False`, no redirects. Bytes must match the requested MD5/SHA-1/SHA-256 and be complete, else nothing is saved. Saved through `evidence.save` (read-only `.bin`, Mark-of-the-Web, record with hashes). Own budget `virustotal_download` (20/day) on top of the API call. Verified live 2026-12-05 with a download-enabled key (on a benign sample).
- **Console**: `vtrel [target] [rel ...]`, `vtdl <hash>` (y/N confirmation) via `StealthService` sharing the console's manager and Tor engine; `formatter.format_vt_relations`.

## v1.1.30

Roadmap from an MCP user's feature request (P1–P8), agreed 2026-12-05: v1.1.30 P5a/P6/P8-small, v1.1.31 reverse_lookup + record_search (DNSDB first; ViewDNS; SecurityTrails optional for licensed users), v1.1.32 shodan_search/shodan_history + fingerprint helpers, v1.1.33 bulk_lookup (up-front budget, job id), v1.1.34 urlscan_result + static decoder, v1.1.35 case store + export with tiers + baseline_check.

- **Known noise** (`noise.load_known_noise` / `known_noise_reason` / `tag_known_noise`): `resources/known_noise.txt` (bundled) + `known_noise.txt` in the key folder (or `STEALTHOPS_KNOWN_NOISE`). Lines `domain <suffix>  # reason` (matches the suffix and every subdomain) and `label <regex>` (first label of names with ≥3 labels). Applied in `tag_entities` after the other tags; the target and its parents are never tagged. Tag `noise=known_junk_domain` + `noise_reason` naming the list; lookup warns with the count.
- **Evidence access**: `evidence.list_records(query, since)` reads `index.jsonl` (URL/host substring or SHA-256 prefix, ISO `since`), newest first; `evidence.get_record(id, include_body, max_chars)` accepts only `records/…json` ids, resolves under the root (no traversal), returns metadata + `body_path`; bodies only as UTF-8 text (NUL or invalid UTF-8 → binary → hash only), cap 64 KB default / 1 MB max. MCP `evidence_list` / `evidence_get`, route `mode: local`, no network.
- **Route**: `route.registry_via_tor` on every envelope (from `TOR_CATEGORIES[mode]`). `rdap_domain` stores the fetch mode in its cache entry (`_fetched_route_mode`); cache hits report that (`cached_fetch_mode`), or `null` + "unknown" for entries cached before v1.1.30.
- **urlscan `distinct`**: `domain` / `apex` / `ip` groups the returned page (scans, first/last scan, latest example); validated before any API call.

## v1.1.31

- **DNSDB value search** (`dnsdb.value_search` / `raw_search` / `txt_variants`, APIv2 only; verified live): NS/MX via `lookup/rdata/name/<host>/NS|MX`; TXT exact via `lookup/rdata/raw/<hex>/TXT` where hex = wire format (1-byte length + UTF-8), which is **case-sensitive**; variants via Flex `glob/rdata/*<value>*/TXT` (case-insensitive, distinct values with `raw_rdata`), each resolved with a raw lookup (≤10). Rows aggregate per owner name with ISO first/last seen; `time_last_after` from `seen_after`; `limit_hit` when rows == limit. APIv2 404 = no results.
- **ViewDNS** `viewdns.reverse(kind, query, page)` (reversens / reversemx / reversewhois; `domains` or `matches`, totals and pages, 10,000 per page). **SecurityTrails** `securitytrails.domain_search` (POST `/v1/domains/list`, filters ns / mx / txt / whois_email or whois_organization); used only when named (small quotas; others may have licenses).
- **`pivots.py`** (zero project imports): `SHARED_NS` / `SHARED_MX` (registrar defaults, parking, big DNS/mail hosts; Cloudflare and Route 53 patterns) → warnings; `whois_refusal` (per-domain privacy e-mails, privacy/redaction placeholders, contact-form URLs) → `pivot_refused` with no call.
- **Service**: `_keyed_call(provider, fn)` (budget + key rotation + redaction; `_vt_call` uses it). `reverse_lookup(kind, query, ..., sources, seen_after, max_results)`: 1–4 hosts; several hosts → intersection, `weak_alone`. `record_search(type, value, ...)`: txt exact + variants (`match` exact/variant, `matched`), ns/mx delegate to `reverse_lookup`. Cache scope `pivot:search`; keys hex-encode the value because `cache._cache_key` lower-cases (this also bit urlscan queries, now hex too). Entities newest first, known noise tagged and last.

## v1.1.32

- **`fingerprints.py`** (zero imports): pure-Python MurmurHash3 x86_32 (signed, = `mmh3.hash`; no new dependency). `favicon_hash` = mmh3 of `base64.encodebytes(bytes)` (76-char lines); `html_hash` = mmh3 of the body; `title_hash` = mmh3 of the title. All three verified against a live Shodan banner (scanme.nmap.org). `headers_hash` input format isn't documented, so it's accepted as a value only. `shodan_query(kind, value)` validates and maps kinds to filters.
- **Shodan adapter**: `count` (free), `search` (1 credit/page for filtered queries or page > 1), `history` (`?history=true`, free; consecutive banners with the same fingerprint collapse into spans per port/transport), `api_info`, `banner()` field extraction. Key is a URL parameter → errors carry exception types only; one 429 retry (~1 req/s).
- **Service**: `shodan_search` (count first; zero total or `count_only` → no search, no credit; budget `shodan_search` month=100 checked only when a credit would be spent; cached pages free; `credit_cost`, `next_page`, `distinct_ips`; account credits from `/api-info`, which can lag; `html_hash` caveat warning). `shodan_history` (public IPs only; `pivot_queries` from every distinct hash/JARM/cert; CN → domain entities). `fingerprint_search(kind, value | evidence_sha256)` via `evidence.read_blob`. `active_fetch` adds `fingerprints` (html/title hash + queries); `asset_hash` adds `favicon_hash` for images.
- Censys search deferred (PAT key; platform search access unverified).

## v1.1.33

- **`bulk_lookup(targets, providers, on_budget, wait_seconds, fresh)`**: ≤500 targets (refanged, deduped), default providers = the bulk triage preset (VT, AbuseIPDB, GreyNoise, OTX, ipinfo). `_bulk_plan` resolves providers per target type and counts **uncached** calls per provider against `budget.snapshot` remaining (day/month; minute windows are waited out per call as in `lookup`). `refuse` → `budget_insufficient` + plan, nothing runs; `trim` → the provider runs only on the first N uncached targets (`trimmed`). Job = daemon thread, 3 targets in parallel, each a `lookup(summary=True)`; one failing target can't sink the job. Jobs are in-process (`_bulk_jobs`, last 20 finished kept).
- **Rows**: target, type, network (/24 IPv4, /48 IPv6), ASN/org/country (first provider that has them), provider summary strings as verdicts, errors, first/last seen over entities, entity counts, noise flags, `from_cache`. **Entities** merged per (type, value) with sources, targets and `target_count`, sorted noise last then most-shared first; a target itself is dropped unless another target links to it. `networks` = /24s holding several targets.
- "/24 caching" from the roadmap became /24 grouping: every IP-keyed provider answers per IP, so there's nothing network-level to reuse (ASN-only providers don't run on IPs).
- `bulk_status(job_id, offset, limit)`: rows paged in target order; entities on the first page only.

## v1.1.34

- **urlscan adapter**: `result(uuid)` parses `/api/v1/result/<uuid>/` (task, page, verdicts overall/engines/community, lists, per-request url/type/status/mime/ip/asn/size/sha256, redirect hops of the first request, certificates, links, `inputNames`/`inputTypes`, console, Wappalyzer apps). `dom(uuid)` and `response_body(sha256)` stream with byte caps (2 MB / 1 MB). 404 → `scan_not_found`. All verified live.
- **`decode.py`** (zero imports, never executes): regex-recognised `atob`/`Buffer.from`/`base64_decode` arguments and ≥80-char base64 literals, `String.fromCharCode(...)`, ≥8 `\xNN`/`\uNNNN` escapes, ≤255 integer arrays (XOR key from a nearby `^ N`, else plain bytes), and single-byte XOR brute force on base64 blobs that only become text with URL/HTML/JS markers. Results must be ≥85% printable; nested encodings followed one level (`base64>base64`); literals inside an already-decoded payload aren't counted twice. `public_view` drops the internal full decode.
- **Service `urlscan_result(uuid, dom, scripts, max_scripts)`**: accepts a uuid or result URL; one `_keyed_call("urlscan")` collects result + main document body + DOM + up to 25 scripts (same-apex first; `COMMON_SCRIPT_HOSTS` libraries skipped, >1 MB skipped). Per body: trackers, contacts, indicators, page flags (document/DOM), Shodan fingerprints (main document), decoded payloads with their indicators/trackers. Cache scope `urlscan:result`, 7-day TTL (a stored scan is immutable). Entities: page host/IP, redirect URLs, contacted domains/IPs, linked domains, identifiers, URLs referenced but not contacted, decoded indicators (`extracted_from: decoded_inline_payload`, listed first). Warnings: malicious verdict, password field, obfuscation, decode caveat, snapshot date.

## v1.1.35

- **`cases.py`** (keystore lazily): SQLite `cases.db` in the key folder (`STEALTHOPS_CASES_DB`). `case_entities` keyed (case, type, value); sources / relations / tools / targets merged as JSON lists (≤50), seen window widened, `noise` sticky, `extracted_from` cleared once the value is seen outside a decoded payload. Tiers pivot / detect / review / context: `suggest_tier` (noise → context; decoded → review; tracker/contact/email/hash → pivot; asn/pulse → context; else review); an analyst tier (`tier_source: analyst`) is never overwritten. `export` writes JSON or CSV (UTF-8 BOM) to `STEALTHOPS_EXPORT_DIR` or ~/Downloads, defanged by default (links dropped for defanged url/domain/ip), noise left out by default.
- **Service**: `_envelope` adds `tier` to every entity and, while a case is open, adds the full entity list (first page only; not case/export tools) with `case: {name, added}`. Tools `case_open/close/list/show/tag/add`, `export` (annotation: local write, not open-world).
- **`baseline_check(name_pattern, asn, n, observed, seen_after)`**: suffix or glob matcher; samples from RIPEstat announced IPv4 prefixes (size-weighted) or global random addresses (up to 8n tries for n with data); DNSDB `lookup/rdata/ip/<ip>` (`dnsdb.ip_names`). Verdicts consistent_with_background (observed ≤ 2× background), above_background (> 3×, or > 3/n when no random hit), likely_noise (≥ 5% without observed), not_seen_on_random_ips, inconclusive.
- **`ct_search`** (`enrichment/providers/crtsh.py`): `?q=%.<domain>&output=json[&exclude=expired]`, timeout 90 s, one retry; per-name validity windows, issuers, wildcards, co-certificate names (> 10 foreign names on one certificate → `shared_certificate` noise). Cache scope `crtsh`.
- **Tranco** (`enrichment/providers/tranco.py`): `/api/ranks/domain/<registrable>`, process-wide 1.1 s spacing, one 429 retry; `lookup` adds `popularity` for domain/URL targets (cache `tranco`, 24 h) and warns for best 30-day rank ≤ 10,000. Tests stub `rank` (autouse) — `tranco.REAL_RANK` under netjail.
- **Loose ends**: network WHOIS gets the origin ASN from RIPEstat `network-info` (registry route, ~0.7 s, all RIRs) before port-43 WHOIS (up to ~5 s, often no `origin:`), plus `routed_prefix`. `TorEngine.preview_update_source` cached 6 h (10 min on failure; refreshed after an install) — the web home page fetched the Tor download index on every load. DNSDumpster stays passive-third-party: its developer docs describe serving its own databases.
- Deferred: lookup-level /24 sharing of RDAP / network WHOIS across IPs (P8) — the core engine's per-IP cache already avoids repeats.

## v1.1.36

- **Console Tor**: `TorEngine.warm_up_async(install_missing, force_update)` does everything on its thread, including the daily runtime update check and a first-time download. `phase` comes from updater status lines ("downloading Tor (NN%)", "installing Tor"); a thread-local flag stops background status from printing over the prompt; `on_ready(ok, message)` drives a notice. `status_text()` feeds the banner; `has_tor_binary()` is a cheap check. Startup takes under a second; `--install-tor` and `tor install` run in the background.
- **Routing**: category `target` (header fetch) never falls back to direct; `_proxies_for` raises and `header_inspect` turns it into `header_error`. Other categories keep the warn-and-fallback rule.
- **Console headers**: `headers on` says how headers will travel (via Tor and its state, direct in public, disabled by passive); `headers [target]` with nothing stored fetches now (in the background through Tor).
- **Retest fixes**: `fingerprints.is_image` gates favicon hashes (asset_hash: HTTP 200 + image magic; `fingerprint_search` from evidence). `pivots.shared_host_is_noise` → `noise: shared_host` on reverse results. Reverse NS/MX: `first_seen_after` (DNSDB `time_first_after`), automatic for pairs that overflow with `seen_after`; `complete` and `strategy` fields. ct_search: `ct_mass_issuance` noise (`noise.looks_random`, or more than 50 single-certificate names under one parent); the issuer parser handles quoted `O="..., Inc."`. baseline_check: `max_queries`, `dnsdb_queries`, `observed_basis`, both background rates. `_shrink_to_fit` in `_envelope` (except evidence_get/export): caps tool lists to 10, then strings to 1000 characters (not bodies), then halves the entity page (next_offset follows). Decoder `xor_key_var`: two `atob()` variables combined with `charCodeAt ^ charCodeAt` (the shorter is the key). Bulk: ASN normalized to `AS<n>` (OTX "ASNone" dropped), geo from ipinfo/Shodan first (`*_source`), per-provider failure warnings. Shodan: banner strings stripped, error-page title/html hashes skipped, `strength` per pivot query, `fingerprints.generic_title(_for_hash)` warnings; a hint when the account's credits far exceed the budget. Known-noise list reloaded on mtime/size change (bare names = domain entries). Smaller fixes: pivot envelope `target`/`target_type` swap, Tranco 30-day window, local route text, `registry_via_tor` on every route (copied, not mutated), export defangs relations/targets/notes, plain UTF-8 CSV, UTC filename. urlscan `distinct="apex"` groups shared-platform hosts per customer (PSL private section + `EXTRA_PLATFORM_SUFFIXES`). `cache.put` returns False and sets `last_error`; urlscan_result warns when its store fails (the reported repeat-call cache miss couldn't be reproduced).

## Open items
- **Validin licence:** MCP use by you personally fits the single-user licence. Validin stays `personal_only`, so it is unavailable when SERVER_MODE or TRAINING_MODE is set.
- **Plugin packaging** (MCP config plus a methodology skill): decide after Phase 4.
