"""Tor onion-service addresses (zero project imports, no network).

Only v3 addresses (56 base32 characters, ed25519 key + checksum + version 3) are accepted:
v2 addresses were retired by Tor in 2021 and no longer resolve.  The checksum catches a
mistyped or altered address before anything is sent.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

_V3_LABEL_RE = re.compile(r"^[a-z2-7]{56}$")
_FIND_RE = re.compile(r"(?<![a-z2-7])([a-z2-7]{56})\.onion\b", re.I)


def is_onion_host(host: Any) -> bool:
    return str(host or "").lower().rstrip(".").endswith(".onion")


def service_label(host: Any) -> str:
    """The 56-character service label of an onion host (subdomain labels dropped)."""
    labels = str(host or "").lower().rstrip(".").split(".")
    return labels[-2] if len(labels) >= 2 else ""


def check_v3(host: Any) -> str | None:
    """None when host is a valid v3 onion address (subdomains allowed), else the reason."""
    label = service_label(host)
    if len(label) == 16 and re.fullmatch(r"[a-z2-7]{16}", label):
        return "v2 onion address: retired by Tor in 2021, no longer reachable"
    if not _V3_LABEL_RE.match(label):
        return "not a v3 onion address (56 base32 characters before .onion)"
    raw = base64.b32decode(label.upper())
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34:35]
    if version != b"\x03":
        return "not a v3 onion address (version byte is not 3)"
    if hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2] != checksum:
        return "onion address checksum does not match (mistyped or altered address)"
    return None


def find_onions(text: Any) -> list[str]:
    """Valid v3 onion hosts mentioned in text, lower-cased, in order of appearance."""
    out: list[str] = []
    for match in _FIND_RE.finditer(str(text or "")):
        host = f"{match.group(1).lower()}.onion"
        if host not in out and check_v3(host) is None:
            out.append(host)
    return out
