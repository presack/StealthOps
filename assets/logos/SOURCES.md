# Logo sources

The icons in this folder are trademarks of their owners. They appear in `assets/integrations.svg`
(the README graphic) solely to show which services StealthOps works with. They imply no
endorsement, partnership or affiliation.

How they were chosen (checked 2026-12-20):

- Each icon is the company's own, downloaded from its own website (its site icon / app icon), with
  no changes to shape or colour. It was only resized to 64 x 64 PNG. Icons smaller than that were
  enlarged without smoothing, so no detail was invented.
- A company that publishes logo rules was checked against them. A company that requires written
  permission for any logo use is shown by name only.
- Anyone who owns one of these marks and wants it removed: open an issue, and it will be replaced
  by the name.

| File | Owner | Downloaded from | Original | SHA-256 of original (first 16) | Rule |
|---|---|---|---|---|---|
| `abusech.png` | abuse.ch | https://abuse.ch/favicon.ico | 16px, nearest-neighbour (no smoothing) | `e4805c69184ae414` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `abuseipdb.png` | AbuseIPDB | https://www.abuseipdb.com/apple-touch-icon.png | 144px, downscaled | `a09a4512027f1871` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `censys.png` | Censys | https://censys.com/wp-content/uploads/Censys-Favicon.jpg | 800px, downscaled | `e320b4a0085f58b5` | Publishes logos for others: "Please use the following logos when representing Censys" (censys.com/censys-brand, guidelines PDF: no recolouring, stretching or outlining). The icon is the one on its own site. |
| `dnsdb.png` | DomainTools (DNSDB) | https://cdn.prod.website-files.com/6914bc46af7a937a5c07ee9e/69603921725e55d439a0bcf4_dt-webclip.png | 256px, downscaled | `918313db7042ecc8` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `dnsdumpster.png` | DNSDumpster (HackerTarget) | https://dnsdumpster.com/static/favicon.ico?v=73442bf9b1 | 32px, nearest-neighbour (no smoothing) | `73442bf9b186732a` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `greynoise.png` | GreyNoise Intelligence | https://cdn.prod.website-files.com/625f93b2923b4f2b1f2e7b64/625f93b2923b4f7fb02e7c32_gn_favicon_256.png | 256px, downscaled | `0929a907117efc85` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `mxtoolbox.png` | MxToolbox | https://mxtoolbox.com/public/favicon/apple-touch-icon.png | 180px, downscaled | `e480cada96881a2c` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `otx.png` | LevelBlue (AlienVault OTX) | https://otx.alienvault.com/favicon.ico | 128px, downscaled | `5d9f71f3131b1682` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `securitytrails.png` | SecurityTrails (Recorded Future) | https://securitytrails.com/favicon.ico | 48px, nearest-neighbour (no smoothing) | `758a83790a0e114e` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `shodan.png` | Shodan | https://www.shodan.io/static/img/apple-touch-icon-192.png | 192px, downscaled | `3c278a1796a7b9f9` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `triage.png` | Recorded Future (Triage, shown as Recorded Future Sandbox) | https://tria.ge/static/icons/apple-touch-icon.png | 120px, downscaled | `e15608dd3f0d53bb` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `urlscan.png` | urlscan GmbH | https://urlscan.io/img/urlscan_256.png | 128px, downscaled | `48cdea2dd75a0def` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `validin.png` | Validin | https://www.validin.com/apple-touch-icon.png | 500px, downscaled | `b440d78ea293ce87` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `viewdns.png` | ViewDNS.info | https://viewdns.info/apple-touch-icon.png | 129px, downscaled | `dea78448deb2c4eb` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |
| `spur.png` | Spur Intelligence | https://spur.us/images/apple-touch-icon.png (saved by hand: the site refuses automated downloads) | 180px, downscaled | `1a5866e6dccc6e5b` | No published logo or brand-use rules found (terms only reserve ownership of the marks). Icon taken from the company's own site. |

## Shown by name only

| Service | Why |
|---|---|
| VirusTotal | A Google brand. Google requires written permission to use its brand features (logos included): about.google/brand-resource-center/brand-terms. Could be requested via Google's brand permissions form. |
| Hybrid Analysis | A CrowdStrike service. CrowdStrike grants no use of its trademarks without prior written permission. |

The free sources (RDAP, RIPEstat, crt.sh, cloud ranges and the rest) are listed by name on purpose:
they are public data, not integrations, and the big cloud companies require permission for their
logos.

## Updating

`python scripts/integrations_graphic.py` rebuilds `assets/integrations.svg` from the provider list in
the code. `tests/test_integrations_graphic.py` fails when the committed graphic is out of date or an
icon lacks a row here.
