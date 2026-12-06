"""Entry point for source runs, PyInstaller and Docker; the code lives in the stealthops package."""

from stealthops.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
