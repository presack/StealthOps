"""Evidence files for active fetches (never executed).

Layout under the evidence root (default: <key store dir>/evidence, i.e.
%LOCALAPPDATA%\\StealthOps\\evidence on Windows, ~/.config/stealthops/evidence
on Linux; override with STEALTHOPS_EVIDENCE_DIR):

    blobs/<sha[:2]>/<sha256>.bin      response body, content-addressed, read-only
    records/<YYYY-MM-DD>/<HHMMSS>Z_<host>_<sha[:12]>.json
                                      what was fetched, when, how (Tor exit), headers
    index.jsonl                       one line per record, for grep

Bodies get a `.bin` extension, read-only permissions and, on Windows, a
Mark-of-the-Web (Zone.Identifier, Internet zone) so a double-click never
runs a saved kit or script.  Nothing here parses or opens saved files.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_lock = threading.Lock()
_SAFE_HOST = re.compile(r"[^a-z0-9.-]+")


def root() -> Path:
    override = os.environ.get("STEALTHOPS_EVIDENCE_DIR")
    if override:
        return Path(override)
    import keystore
    return keystore._keys_dir() / "evidence"


def _mark_untrusted(path: Path) -> None:
    if sys.platform == "win32":  # before chmod: a read-only file rejects the stream write
        try:  # Mark-of-the-Web: ZoneId=3 (Internet)
            with open(f"{path}:Zone.Identifier", "w", encoding="ascii") as fh:
                fh.write("[ZoneTransfer]\r\nZoneId=3\r\n")
        except OSError:
            pass
    try:
        os.chmod(path, stat.S_IREAD | (stat.S_IRGRP | stat.S_IROTH if sys.platform != "win32" else 0))
    except OSError:
        pass


def save(tool: str, url: str, body: bytes, sha256: str, truncated: bool, metadata: dict[str, Any]) -> dict[str, Any]:
    """Store body + metadata.  Returns {sha256, body_path, record_path, root}."""
    base = root()
    now = datetime.now(timezone.utc)
    blob = base / "blobs" / sha256[:2] / f"{sha256}.bin"
    host = _SAFE_HOST.sub("_", (urlparse(url).hostname or "unknown").lower())[:80]
    record_dir = base / "records" / now.strftime("%Y-%m-%d")
    record = record_dir / f"{now.strftime('%H%M%S')}Z_{host}_{sha256[:12]}.json"
    with _lock:
        blob.parent.mkdir(parents=True, exist_ok=True)
        record_dir.mkdir(parents=True, exist_ok=True)
        if not blob.exists():  # content-addressed: identical bodies stored once
            tmp = blob.with_suffix(".tmp")
            tmp.write_bytes(body)
            tmp.replace(blob)
            _mark_untrusted(blob)
        n = 1
        while record.exists():
            n += 1
            record = record_dir / f"{now.strftime('%H%M%S')}Z_{host}_{sha256[:12]}_{n}.json"
        doc = {
            "tool": tool,
            "url": url,
            "fetched_at": now.isoformat().replace("+00:00", "Z"),
            "body_sha256": sha256,
            "body_bytes": len(body),
            "body_truncated": truncated,
            "body_file": str(blob.relative_to(base)).replace("\\", "/"),
            **metadata,
        }
        record.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
        with open(base / "index.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"fetched_at": doc["fetched_at"], "tool": tool, "url": url, "sha256": sha256,
                                 "record": str(record.relative_to(base)).replace("\\", "/")}) + "\n")
    return {"sha256": sha256, "body_path": str(blob), "record_path": str(record), "root": str(base)}
