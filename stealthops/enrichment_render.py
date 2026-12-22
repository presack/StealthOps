"""Text rendering of enrichment results (console, CLI report, PDF).

Every provider is rendered from its human view (stealthops.views.build), the same items the web
panel shows, so the interfaces agree.  `full` lifts every cap and never cuts a cell; bookkeeping
fields stay hidden either way (`json on` / `--json` show the whole payload).
"""

from __future__ import annotations

from typing import Any

from stealthops import views
from stealthops.formatter import _c

_WHOLE_COLS = {"sha256", "sha1", "md5"}  # hashes are pivots: never cut
_LINK_COLS = {"link", "result_url"}  # the console shows these under `full` (the web makes them links)
_LONG_COLS = {"url", "name", "comment", "title", "names", "rdata_text", "answer", "info", "hostnames",
              "pulse", "value", "issuers", "matching_names", "link", "result_url", "ioc", "signature",
              "shared_cert_names", "contact", "org", "products", "sha256"}


class EnrichmentRenderer:
    """`full` lifts every display cap (console `full`, PDF reports)."""

    _TONES = {"bad": "91", "warn": "93", "good": "92", "muted": "90"}
    _PALETTE = {
        "virustotal": "91", "abuseipdb": "31;103", "greynoise": "30;107", "censys": "96",
        "shodan": "94", "spur": "95", "mxtoolbox": "92", "viewdns": "93",
        "dnsdb": "96;44", "dnsdumpster": "36", "securitytrails": "34;103",
        "spamhaus": "97;41", "ripestat": "36;44", "peeringdb": "94;47", "abusech": "91;47",
        "hybridanalysis": "91;100", "triage": "95;100", "mnemonic": "36;100", "torproject": "35;100",
        "wayback": "33", "crtsh": "32", "validin": "35;107",
    }

    def __init__(self, full: bool = False) -> None:
        self.full = full

    def _tone(self, text: str, tone: Any, use_color: bool) -> str:
        code = self._TONES.get(str(tone or ""))
        return _c(True, text, code) if use_color and code else text

    def provider_header(self, name: str, use_color: bool) -> str:
        label = f"[{views.display_name(name)}]"
        return _c(True, label, self._PALETTE.get(name, "97")) if use_color else label

    def _table(self, item: dict, lines: list[str]) -> None:
        rows = item["rows"]
        cap = len(rows) if self.full else views.DEFAULT_CAP
        shown = rows[:cap]
        total = item.get("total") or len(rows)
        count = f"{len(rows)} of {total:,}" if total > len(rows) else f"{len(rows)}"
        lines.append(f"- {item['label']} ({count}):")
        pairs = [(c, h) for c, h in zip(item["columns"], item["headers"]) if self.full or c not in _LINK_COLS]
        if not pairs:
            pairs = list(zip(item["columns"], item["headers"]))
        cols, headers = [c for c, _ in pairs], [h for _, h in pairs]
        widths = []
        for col, head in zip(cols, headers):
            limit = 10_000 if self.full or col in _WHOLE_COLS else (40 if col in _LONG_COLS else 28)
            widths.append(min(limit, max(len(head), *(len(str(r.get(col) or "")) for r in shown))))
        lines.append("    " + " | ".join(f"{h[:w]:<{w}}" for h, w in zip(headers, widths)).rstrip())
        lines.append("    " + "-+-".join("-" * w for w in widths))
        for row in shown:
            cells = []
            for col, w in zip(cols, widths):
                text = str(row.get(col) or "")
                if len(text) > w:
                    text = text[: max(1, w - 3)] + "..."
                cells.append(f"{text:<{w}}")
            lines.append("    " + " | ".join(cells).rstrip())
        if len(rows) > len(shown):
            lines.append(f"    ... {len(rows) - len(shown)} more (`full` shows them)")

    def _values(self, item: dict, lines: list[str]) -> None:
        values = item["values"]
        total = item.get("total") or len(values)
        cap = len(values) if self.full else (views.DEFAULT_CAP if any(len(x) > 40 for x in values) else 20)
        shown = values[:cap]
        count = f"{len(values)} of {total:,}" if total > len(values) else str(len(values))
        more = f" ... {len(values) - len(shown)} more (`full` shows them)" if len(values) > len(shown) else ""
        if any(len(x) > 40 for x in shown):
            lines.append(f"- {item['label']} ({count}):")
            lines.extend(f"    {x}" for x in shown)
            if more:
                lines.append("   " + more)
        elif len(values) == 1 and total == 1:
            lines.append(f"- {item['label']}: {shown[0]}")
        else:
            lines.append(f"- {item['label']} ({count}): {', '.join(shown)}{more}")

    def render_items(self, provider: str, items: list[dict], lines: list[str], use_color: bool) -> None:
        header = self.provider_header(provider, use_color)
        rest = items
        if items and items[0].get("headline"):
            header += " " + self._tone(str(items[0]["text"]), items[0].get("tone"), use_color)
            rest = items[1:]
        lines.append(header)
        for item in rest:
            if "rows" in item:
                self._table(item, lines)
            elif "values" in item:
                self._values(item, lines)
            elif "url" in item:
                lines.append(f"- {item['label']}: {item['url']}")
            else:
                lines.append(f"- {item['label']}: " + self._tone(str(item.get("text") or ""), item.get("tone"),
                                                                 use_color))

    def view_render(self, provider: str, payload: dict, lines: list[str], use_color: bool,
                    target: str | None = None) -> None:
        self.render_items(provider, views.build(provider, payload, target), lines, use_color)

    def render(self, enrichment_data: dict) -> str:
        use_color = bool(enrichment_data.get("_use_color"))
        lines: list[str] = ["=== ENRICHMENT ONLY ===  [source: optional provider APIs]"]
        selection = list(enrichment_data.get("selection", []))
        resolved = list(enrichment_data.get("resolved", []))
        if selection != resolved or not resolved:  # a single named provider needs neither line
            lines.append(f"Selection: {', '.join(selection) or '-'}")
            lines.append(f"Resolved: {', '.join(resolved) or '-'}")
        skipped = enrichment_data.get("skipped", []) or []
        not_applicable = [views.display_name(str(s.get("provider", "-"))) for s in skipped
                          if str(s.get("reason", "")).startswith("unsupported_target_type")]
        if not_applicable:
            lines.append(self._tone("Not applicable to this target type: " + ", ".join(not_applicable),
                                    "muted", use_color))
        for item in skipped:
            if not str(item.get("reason", "")).startswith("unsupported_target_type"):
                lines.append(f"- skipped {views.display_name(str(item.get('provider', '-')))}: "
                             f"{item.get('reason', '-')}")
        providers = enrichment_data.get("providers", {})
        if not providers:
            lines.append("No provider results.")
            return "\n".join(lines)
        for provider in views.ordered(providers):
            self.view_render(provider, providers.get(provider, {}), lines, use_color, enrichment_data.get("target"))
        return "\n".join(lines)
