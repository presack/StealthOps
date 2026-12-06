"""Regenerate the README screenshots (Windows: needs Microsoft Edge for headless capture).

Real console/CLI output (ANSI) -> terminal-styled HTML -> headless Edge PNG; web pages are
captured from a running dashboard.  Only public targets (example.com, 1.0.0.1) are queried, and a
scratch case DB / export dir is used, so your own case store is untouched.

    python scripts/screenshots.py <outdir> console      # console transcript
    python scripts/screenshots.py <outdir> cli          # CLI transcript
    python scripts/screenshots.py <outdir> render       # console.png / cli.png from the transcripts
    python main.py --web --port 5798 &                  # then:
    python scripts/screenshots.py <outdir> web http://127.0.0.1:5798

Crop the PNGs if needed and copy them to assets/ (names in README.md).
"""
from __future__ import annotations

import html
import io
import os
import re
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)
os.environ["STEALTHOPS_CASES_DB"] = str(OUT / "cases.db")
os.environ["STEALTHOPS_EXPORT_DIR"] = str(OUT / "exports")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # repo root: the stealthops package

EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
FG = {30: "#1e1e1e", 31: "#e06c75", 32: "#98c379", 33: "#e5c07b", 34: "#61afef", 35: "#c678dd", 36: "#56b6c2",
      37: "#dcdfe4", 90: "#7f848e", 91: "#ff7b86", 92: "#a8e890", 93: "#f5d67b", 94: "#7cc4ff", 95: "#d89cf6",
      96: "#6fe0ee", 97: "#ffffff"}
BG = {k + 10: v for k, v in FG.items()}
SGR = re.compile(r"\x1b\[([0-9;]*)m")


def ansi_to_html(text: str) -> str:
    out, fg, bg, bold, pos = [], None, None, False, 0
    def span(chunk: str) -> str:
        if not chunk:
            return ""
        style = []
        if fg:
            style.append(f"color:{fg}")
        if bg:
            style.append(f"background:{bg}")
        if bold:
            style.append("font-weight:700")
        esc = html.escape(chunk)
        return f"<span style='{';'.join(style)}'>{esc}</span>" if style else esc
    for m in SGR.finditer(text):
        out.append(span(text[pos:m.start()]))
        pos = m.end()
        for code in [int(c) for c in (m.group(1) or "0").split(";") if c]:
            if code == 0:
                fg, bg, bold = None, None, False
            elif code == 1:
                bold = True
            elif code in FG:
                fg = FG[code]
            elif code in BG:
                bg = BG[code]
    out.append(span(text[pos:]))
    return "".join(out)


def terminal_page(title: str, text: str, width: int = 1000) -> str:
    return f"""<!doctype html><html><head><meta charset='utf-8'><style>
body{{margin:0;background:#0b0d12;padding:24px;font-family:'Segoe UI',sans-serif}}
.win{{width:{width}px;border-radius:10px;overflow:hidden;box-shadow:0 12px 40px rgba(0,0,0,.6);background:#15171e}}
.bar{{height:34px;background:#23262f;display:flex;align-items:center;padding:0 14px;color:#c9ced8;font-size:13px}}
.dot{{width:12px;height:12px;border-radius:50%;margin-right:8px}}
.t{{flex:1;text-align:center;margin-right:60px;font-weight:600}}
pre{{margin:0;padding:16px 20px 22px;color:#dcdfe4;font:14px/1.38 Consolas,'Cascadia Mono',monospace;white-space:pre-wrap}}
</style></head><body><div class='win'><div class='bar'><span class='dot' style='background:#ff5f57'></span>
<span class='dot' style='background:#febc2e'></span><span class='dot' style='background:#28c840'></span>
<span class='t'>{html.escape(title)}</span></div><pre>{ansi_to_html(text)}</pre></div></body></html>"""


def shoot(html_text: str, name: str, width: int, height: int) -> None:
    page = OUT / f"{name}.html"
    page.write_text(html_text, encoding="utf-8")
    png = OUT / f"{name}.png"
    subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--window-size={width},{height}",
                    "--virtual-time-budget=4000", f"--screenshot={png}", page.as_uri()], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    print("wrote", png, png.exists())


def force_color() -> None:
    from stealthops import formatter
    from stealthops import console
    formatter.interactive_stdio = lambda: True
    formatter._ANSI_READY = True
    if hasattr(console, "interactive_stdio"):
        console.interactive_stdio = lambda: True


def run_console(lines: list[str], mode: str) -> str:
    import argparse
    import builtins
    from stealthops import console
    from stealthops.tor_engine import TorEngine
    force_color()
    buf = io.StringIO()
    feed = iter(lines)

    def fake_input(prompt: str = "") -> str:
        cmd = next(feed)
        buf.write(prompt + cmd + "\n")
        return cmd
    builtins.input = fake_input
    console.os.system = lambda cmd: 0  # no screen clear
    args = argparse.Namespace(mode=mode, json=False, block_non_tor=False, headers=False, enrich="off",
                              no_color=False, install_tor=False)
    with redirect_stdout(buf):
        console.run_console(args, TorEngine())
    return buf.getvalue()


def clean(text: str) -> str:
    text = text.replace("\r", "")
    text = re.sub(r"\x1b\[[0-9;]*[A-HJKf]", "", text)  # cursor / clear codes
    home = str(Path.home())
    assert home not in text, "home path leaked into a screenshot"
    return text


which = sys.argv[2] if len(sys.argv) > 2 else "all"

if which in ("console", "all"):
    text = clean(run_console(["case open demo-case", "ct example.com", "case", "exit"],
                             "stealth"))
    (OUT / "console.txt").write_text(text, encoding="utf-8")

if which in ("cli", "all"):
    from stealthops import runner
    from stealthops.core_ops import QueryConfig, StealthQueryEngine
    from stealthops.enrichment import EnrichmentManager
    from stealthops.tor_engine import TorEngine
    force_color()
    runner.interactive_stdio = lambda: False  # no elapsed line
    buf = io.StringIO()
    with redirect_stdout(buf):
        runner.execute_query(StealthQueryEngine(TorEngine(), QueryConfig(route_mode="public")), "1.0.0.1", False,
                             use_color=True, enrichment_manager=EnrichmentManager(), enrichment_selection="ipinfo")
    text = "$ stealthops 1.0.0.1 --enrich ipinfo\n" + clean(buf.getvalue())
    (OUT / "cli.txt").write_text(text, encoding="utf-8")


if which in ("render", "all"):
    con = (OUT / "console.txt").read_text(encoding="utf-8").rstrip()
    con = con[: con.rfind("stealthops[", 0, con.rfind("|demo-case]> exit"))].rstrip() if "exit" in con[-40:] else con
    shoot(terminal_page("stealthops --console", con, 1180), "console", 1230, 1400)
    cli = (OUT / "cli.txt").read_text(encoding="utf-8")
    first, rest = cli.split("\n", 1)
    start = rest.find("=== NETWORK WHOIS")
    start = rest.rfind("\n", 0, max(rest.find("\x1b", max(0, start - 12)), 0)) + 1 if start > 0 else 0
    body = first + "\n\x1b[90m  ... address lookup, WHOIS, DNS and MX sections ...\x1b[0m\n\n" + rest[start:].rstrip()
    shoot(terminal_page("stealthops 1.0.0.1 --enrich ipinfo", body, 1180), "cli", 1230, 1400)

if which in ("web", "all"):
    import requests
    base = sys.argv[3]
    home = requests.get(base + "/", timeout=30).text
    (OUT / "web.html").write_text(home, encoding="utf-8")
    res = requests.post(base + "/query", data={"target": "example.com", "route_mode": "public"}, timeout=120).text
    assert str(Path.home()) not in res and str(Path.home()) not in home
    (OUT / "web-result.html").write_text(res, encoding="utf-8")
    for name in ("web", "web-result"):
        png = OUT / f"{name}.png"
        subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--window-size=1280,900",
                        "--virtual-time-budget=6000", f"--screenshot={png}", (OUT / f"{name}.html").as_uri()],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        print("wrote", png, png.exists())
