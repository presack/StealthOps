"""Build assets/integrations.svg: the services StealthOps works with, for the README.

Run after adding a provider or a logo:  python scripts/integrations_graphic.py
tests/test_integrations_graphic.py fails when the committed SVG is out of date.

Keyed providers come from PROVIDER_SPECS (grouped like `providers`), shown with the company's own
icon from assets/logos/<provider>.png when assets/logos/SOURCES.md records one, else by name.
Free sources are the keyless providers plus the core lookups listed in CORE_FREE below.
"""

from __future__ import annotations

import base64
import html
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from stealthops.enrichment.manager import PROVIDER_SPECS, providers_by_intel_type  # noqa: E402

LOGOS = ROOT / "assets" / "logos"
OUT = ROOT / "assets" / "integrations.svg"

# Shown by name only, with the reason (recorded in SOURCES.md too).
NAME_ONLY = {
    "virustotal": "Google requires written permission to use its brand features",
    "hybridanalysis": "CrowdStrike requires written permission to use its trademarks",
}
# Chip labels where display_name is long or names a parent product.
LABELS = {"abusech": "abuse.ch", "triage": "Triage", "crtsh": "crt.sh", "mnemonic": "Mnemonic",
          "torproject": "Tor relay lists", "spamhaus": "Spamhaus DROP", "ipinfo": "ipinfo"}
# Core lookups that run on every query without a key (not enrichment providers).
CORE_FREE = ["RDAP / WHOIS", "DNS over HTTPS + DNSSEC", "Microsoft 365 / Entra", "Google Workspace",
             "Mail authentication", "Tranco"]
CLOUD_RANGES = "Published ranges: AWS · Azure · Google Cloud · Oracle · Cloudflare · Fastly"

WIDTH, PAD, GAP = 880, 24, 10
CHIP_H, ICON, FONT = 36, 22, 14
FREE_H, FREE_FONT = 28, 12.5
FONT_STACK = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"


def _text_width(text: str, size: float) -> float:
    """Rough width of sans-serif text (no font metrics in an <img> SVG); errs on the wide side."""
    narrow, wide = set("iljt.,:;'|!() /"), set("mwMW@%")
    units = sum(0.3 if c in narrow else 0.86 if c in wide else 0.66 if c.isupper() else 0.53 for c in text)
    return units * size


def _label(name: str) -> str:
    spec = PROVIDER_SPECS[name]
    return LABELS.get(name) or spec.short_name or spec.display_name


def keyed_providers() -> list[str]:
    return [n for _, names in providers_by_intel_type() for n in names if PROVIDER_SPECS[n].env_vars]


def free_sources() -> list[str]:
    keyless = [_label(n) for _, names in providers_by_intel_type() for n in names
               if not PROVIDER_SPECS[n].env_vars]
    return CORE_FREE + keyless


def _flow(items: list[tuple[str, float]], start_y: float, height: float) -> tuple[list[tuple[str, float, float, float]], float]:
    """Place chips left to right, wrapping; returns [(key, x, y, w)] and the y below the last row."""
    x, y, placed = PAD, start_y, []
    for key, w in items:
        if x > PAD and x + w > WIDTH - PAD:
            x, y = PAD, y + height + GAP
        placed.append((key, x, y, w))
        x += w + GAP
    return placed, y + height


def build() -> str:
    parts: list[str] = []
    y = PAD + 4
    parts.append(f'<text x="{PAD}" y="{y + 14}" class="h">WORKS WITH YOUR API KEYS</text>')
    y += 30
    keyed = keyed_providers()
    chips = []
    for name in keyed:
        has_logo = name not in NAME_ONLY and (LOGOS / f"{name}.png").is_file()
        w = 14 + (ICON + 8 if has_logo else 0) + _text_width(_label(name), FONT) + 14
        chips.append((name, w))
    placed, y = _flow(chips, y, CHIP_H)
    for name, x, cy, w in placed:
        parts.append(f'<rect x="{x:.1f}" y="{cy}" width="{w:.1f}" height="{CHIP_H}" rx="18" class="chip"/>')
        tx = x + 14
        logo = LOGOS / f"{name}.png"
        if name not in NAME_ONLY and logo.is_file():
            data = base64.b64encode(logo.read_bytes()).decode()
            parts.append(f'<image x="{tx:.1f}" y="{cy + (CHIP_H - ICON) / 2}" width="{ICON}" height="{ICON}" '
                         f'href="data:image/png;base64,{data}"/>')
            tx += ICON + 8
        parts.append(f'<text x="{tx:.1f}" y="{cy + CHIP_H / 2 + 5}" class="n">{html.escape(_label(name))}</text>')

    y += 26
    parts.append(f'<text x="{PAD}" y="{y + 14}" class="h">FREE, NO KEY NEEDED</text>')
    y += 30
    free = [(label, 12 + _text_width(label, FREE_FONT) + 12) for label in free_sources()]
    free.append((CLOUD_RANGES, 12 + _text_width(CLOUD_RANGES, FREE_FONT) + 12))
    placed, y = _flow(free, y, FREE_H)
    for label, x, cy, w in placed:
        parts.append(f'<rect x="{x:.1f}" y="{cy}" width="{w:.1f}" height="{FREE_H}" rx="14" class="free"/>')
        parts.append(f'<text x="{x + 12:.1f}" y="{cy + FREE_H / 2 + 4.5}" class="f">{html.escape(label)}</text>')
    height = int(y + PAD)

    names = ", ".join(_label(n) for n in keyed)
    title = f"Works with: {names}. Free: {', '.join(free_sources())}; published cloud IP ranges."
    style = (f"text{{font-family:{FONT_STACK}}}"
             ".h{font-size:13px;font-weight:600;letter-spacing:.06em;fill:#57606a}"
             f".n{{font-size:{FONT}px;fill:#1f2328}}.f{{font-size:{FREE_FONT}px;fill:#424a53}}"
             ".chip{fill:#ffffff;stroke:#d0d7de}.free{fill:#eef1f4;stroke:#d8dee4}")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
            f'viewBox="0 0 {WIDTH} {height}" role="img" aria-label="{html.escape(title)}">\n'
            f'<title>{html.escape(title)}</title>\n<style>{style}</style>\n'
            f'<rect width="{WIDTH}" height="{height}" rx="12" fill="#f6f8fa" stroke="#d0d7de"/>\n'
            + "\n".join(parts) + "\n</svg>\n")


def main() -> int:
    OUT.write_text(build(), encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({OUT.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
