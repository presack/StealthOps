"""Rebuild the web dashboard's stylesheet, stealthops/resources/web.css.

The dashboard used to load Tailwind's Play CDN (a third-party request on every page view, and
a script from another site on a page that holds API keys). It now serves this prebuilt file.
Rerun after adding or changing Tailwind classes in stealthops/web_render.py or web_ui.py;
tests/test_web_css.py fails when a class used in those files is missing from the CSS.

Needs the Tailwind CSS v3 standalone CLI (no Node): download `tailwindcss-<os>-<arch>` from
https://github.com/tailwindlabs/tailwindcss/releases (a v3.4.x release; check it against that
release's sha256sums.txt) and pass its path with --cli or TAILWIND_CLI. Build-time only: the
CLI is never bundled and never runs when StealthOps runs.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "stealthops" / "resources" / "web.css"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cli", default=os.environ.get("TAILWIND_CLI") or shutil.which("tailwindcss"),
                        help="path to the Tailwind v3 standalone CLI (default: TAILWIND_CLI or tailwindcss on PATH)")
    args = parser.parse_args()
    if not args.cli:
        print("error: Tailwind CLI not found; pass --cli or set TAILWIND_CLI (see this script's docstring)",
              file=sys.stderr)
        return 2
    version = subprocess.run([args.cli, "--help"], capture_output=True, text=True).stdout
    if "tailwindcss v3." not in version:
        print(f"error: expected a Tailwind v3 CLI, got: {version.strip().splitlines()[:1]}", file=sys.stderr)
        return 2
    cmd = [args.cli, "-c", "scripts/tailwind/tailwind.config.js", "-i", "scripts/tailwind/input.css",
           "-o", str(OUTPUT.relative_to(ROOT)), "--minify"]
    done = subprocess.run(cmd, cwd=ROOT)
    if done.returncode == 0:
        print(f"wrote {OUTPUT.relative_to(ROOT)} ({OUTPUT.stat().st_size:,} bytes)")
    return done.returncode


if __name__ == "__main__":
    raise SystemExit(main())
