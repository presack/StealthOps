"""`stealthops new-case <folder>`: start an investigation folder for Claude Code.

Writes the bundled investigation template (resources/investigation/CLAUDE.md, the one that
ships with this build, so it matches the installed tools) into the folder, fills in the
case name and start date, and creates the notes/data/scripts/reports layout the template
describes. Never overwrites an existing CLAUDE.md unless --force is given.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import sys
from pathlib import Path

from stealthops._version import __version__

TEMPLATE_NAME = "CLAUDE.md"
SUBDIRS = ("notes", "data", "data/downloads", "scripts", "reports")
_NAME_PLACEHOLDER = "<ask the user for a case name>"
_DATE_PLACEHOLDER = "<date of the first session>"


def template_path() -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "resources" / "investigation" / TEMPLATE_NAME


_NAME_PREFIX = "- **Investigation:** "
_DATE_PREFIX = "- **Started:** "


def _header_values(text: str) -> dict:
    """Case name and start date already filled in an existing CLAUDE.md (placeholders skipped)."""
    found = {}
    for line in text.splitlines():
        for key, prefix in (("name", _NAME_PREFIX), ("started", _DATE_PREFIX)):
            if line.startswith(prefix) and key not in found:
                value = line[len(prefix):].strip()
                if value and not value.startswith("<"):
                    found[key] = value
    return found


def render_template(case_name: str | None, started: _dt.date | str | None = None) -> str:
    text = template_path().read_text(encoding="utf-8")
    if case_name:
        # Keep it on one line: the header is a markdown list item.
        text = text.replace(_NAME_PLACEHOLDER, " ".join(case_name.split()), 1)
    if isinstance(started, str):
        date_text = " ".join(started.split())
    else:
        date_text = (started or _dt.date.today()).isoformat()
    return text.replace(_DATE_PLACEHOLDER, date_text, 1)


def create_case(folder: str | Path, name: str | None = None, force: bool = False,
                started: _dt.date | str | None = None) -> dict:
    """Create the case folder. Returns {path, claude_md, created_dirs, overwritten}.

    Raises FileExistsError when CLAUDE.md already exists and force is False, and
    NotADirectoryError when the path exists as a file.
    """
    root = Path(folder).expanduser()
    if root.exists() and not root.is_dir():
        raise NotADirectoryError(f"{root} exists and is not a folder")
    target = root / TEMPLATE_NAME
    existed = target.exists()
    if existed and not force:
        raise FileExistsError(f"{target} already exists (use --force to replace it)")
    # A refresh (--force) keeps the case name and start date of the file it replaces.
    kept = {}
    if existed:
        try:
            kept = _header_values(target.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            kept = {}
    case_name = name or kept.get("name") or root.resolve().name
    text = render_template(case_name, started or kept.get("started"))
    root.mkdir(parents=True, exist_ok=True)
    created = []
    for sub in SUBDIRS:
        d = root / sub
        if not d.exists():
            d.mkdir(parents=True)
            created.append(sub)
    target.write_text(text, encoding="utf-8", newline="\n")
    return {"path": str(root.resolve()), "claude_md": str(target.resolve()),
            "created_dirs": created, "overwritten": existed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stealthops new-case",
        description="Create an investigation folder with a CLAUDE.md that teaches Claude Code "
                    "how to use StealthOps (setup check, API keys, tools, pivots, safety rules).")
    parser.add_argument("folder", nargs="?",
                        help="Folder to create (or an existing folder without a CLAUDE.md)")
    parser.add_argument("--name", help="Case name for the header (default: the folder name)")
    parser.add_argument("--force", action="store_true", help="Replace an existing CLAUDE.md")
    parser.add_argument("--print", dest="print_only", action="store_true",
                        help="Print the template to stdout instead of writing anything")
    args = parser.parse_args(argv)

    if args.print_only:
        sys.stdout.write(render_template(args.name))
        return 0
    if not args.folder:
        parser.error("give a folder, e.g. stealthops new-case MyCase")
    try:
        res = create_case(args.folder, name=args.name, force=args.force)
    except (FileExistsError, NotADirectoryError) as exc:
        print(f"new-case: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"new-case: could not create {args.folder}: {exc}", file=sys.stderr)
        return 1

    verb = "Replaced" if res["overwritten"] else "Wrote"
    print(f"{verb} {res['claude_md']} (StealthOps {__version__} template)")
    if res["created_dirs"]:
        print("Created: " + ", ".join(d + "/" for d in res["created_dirs"]))
    print()
    print("Next:")
    print(f"  cd \"{res['path']}\"")
    print("  claude")
    print("  > I want to investigate <domain, IP, URL or hash>")
    print()
    print("If Claude has no StealthOps tools yet, register the MCP server once:")
    print("  claude mcp add -s user stealthops -- stealthops mcp --allow-active")
    print("API keys: run `stealthops --configure-keys` yourself; never paste keys into the chat.")
    return 0
