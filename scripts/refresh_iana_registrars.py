"""Refresh stealthops/resources/iana_registrars.csv (IANA registrar ID -> name) at release time.

Never fetched at runtime.  Usage: python scripts/refresh_iana_registrars.py
"""

from __future__ import annotations

import csv
import io
import sys
from pathlib import Path

import requests

URL = "https://www.iana.org/assignments/registrar-ids/registrar-ids-1.csv"
OUT = Path(__file__).resolve().parent.parent / "stealthops" / "resources" / "iana_registrars.csv"


def main() -> int:
    response = requests.get(URL, timeout=(10, 60))
    response.raise_for_status()
    rows = list(csv.reader(io.StringIO(response.text)))
    if not rows or rows[0][:2] != ["ID", "Registrar Name"]:
        print(f"unexpected header: {rows[:1]}", file=sys.stderr)
        return 1
    with open(OUT, "w", encoding="utf-8", newline="") as fh:
        fh.write(f"# IANA registrar IDs -> registrar name. Source: {URL}\n")
        fh.write("# Refresh at release time (never fetched at runtime): python scripts/refresh_iana_registrars.py\n")
        writer = csv.writer(fh, lineterminator="\n")
        count = 0
        for row in rows[1:]:
            if len(row) >= 2 and row[0].strip().isdigit() and row[1].strip():
                writer.writerow([row[0].strip(), row[1].strip()])
                count += 1
    print(f"{count} registrars -> {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
