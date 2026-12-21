# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

- **Preferred:** GitHub private vulnerability reporting — the **Security** tab of this repository, then **Report a vulnerability**.
- If that option is not shown, open an issue that says only that you have a security report and would like a private channel. Leave the details out.

Useful in a report: the version (`stealthops --version`), the interface (console, CLI, web dashboard, MCP server, or library), the mode (`public`, `stealth`, `strict`, passive-only), and the steps to reproduce. Never include API keys or real investigation data; synthetic values are enough.

Fixes go into the next release. Only the latest release is supported.

## What counts

The project's guarantees are where a bug matters most:

- A request that reaches the target, or infrastructure the target controls, outside Tor when the mode routes it through Tor, or at all in passive-only mode.
- A Tor-routed request that falls back to a direct connection when it shouldn't (header fetches and `active_fetch` never fall back).
- An API key, or the user's own IP address, showing up in output, logs, cache files, case exports, evidence records or MCP results.
- An MCP tool that contacts the target, downloads a sample, or starts a scan without the server flag that enables it (`--allow-active`, `--allow-downloads`, `--allow-scans`).
- Content from a fetched page, a sample, or a provider response being executed, rendered as live HTML in the dashboard, or followed as a link the user didn't choose.
- In server mode: authentication, session, or per-user key isolation problems.
- The web dashboard acting on a request another website made (cross-site request forgery, DNS rebinding), or sending a stored API key back to the browser in server mode.
- Deployments: the container or the `deploy/` scripts serving the dashboard without a login (personal mode), training mode accepting empty credentials, or `--web` listening beyond loopback in personal mode without `--allow-remote-personal`.
- Updates and installers installing a binary whose SHA-256 doesn't match the release's `checksums.txt`.

Out of scope: rate limits and terms of service of third-party providers, and attacks that need local administrator access or the user's key files.

## Intended use

StealthOps is for defensive investigation: threat intelligence, incident response, abuse and fraud investigation, research and teaching. It never port-scans, exploits or authenticates to anything itself. Everything that reaches a target is opt-in: header fetches and the MCP active tools go through Tor in stealth and strict mode, and a Shodan on-demand scan is run by Shodan, from Shodan's network, after you confirm it. See the README's "Intended use" section.
