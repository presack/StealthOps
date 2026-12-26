"""Remote-access tool configuration from command lines and service names.

Zero project imports, no network.  Sandbox reports (VirusTotal behaviour summaries)
show how an installer starts its agent; the arguments say which server the agent
belongs to.  `parse(texts)` returns one config per tool instance found:

- ScreenConnect / ConnectWise Control: relay host `h=`, port `p=`, session `s=`, and
  the instance public key `k=` as `instance_key_sha256`: the SHA-256 of the DECODED key
  bytes (URL-decoded until stable, non-base64 characters dropped, base64-decoded, cut to
  the PUBLICKEYBLOB's declared length 20 + bitlen/8).  Sandboxes double-encode and cut
  the value; a cut key gives `instance_key_truncated: true` and no hash (never an
  identity).  The 16-hex instance thumbprint comes from `ScreenConnect Client
  (<thumbprint>)` in any service name, folder or registry path.  Records with the same
  thumbprint are one instance: differing values go to `<field>_variants`.
- MeshCentral: `MeshServer` URL and `ServerID` (the server certificate hash, public);
  `MeshID` is an enrollment value: hashed.
- TacticalRMM: `--api` URL, `--client-id`, `--site-id`, `--agent-type`; `--auth` is an
  enrollment token: hashed, never returned.

`mask(text)` replaces those secret / bulky values inside a command line with
`[sha256:<first 16 hex>]` so the line itself can be shown.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, Iterable
from urllib.parse import parse_qs, unquote, urlsplit

_SC_THUMB_RE = re.compile(r"(?i)(?:ScreenConnect|ConnectWise Control) Client \(([0-9a-f]{16})\)")
_SC_QUERY_RE = re.compile(r"\?((?:[A-Za-z]{1,2}=[^&\s\"']*&?)+)")
_SC_HINT_RE = re.compile(r"(?i)screenconnect|connectwise")
_MESH_RE = re.compile(r"(?i)\b(MeshServer|ServerID|MeshID|MeshName)\s*[=:]\s*\"?([^\s\"';]+)")
_TRMM_RE = re.compile(r"(?i)(?:^|\s)--?(api|client-id|site-id|agent-type|auth)(?:\s+|=)\"?([^\s\"']+)")
_TRMM_HINT_RE = re.compile(r"(?i)tacticalrmm|tacticalagent|tactical\s*rmm|trmm")

# cheap pre-filter for strings worth parsing (any field of a sandbox report)
_CANDIDATE_RE = re.compile(r"(?i)screenconnect|connectwise|[?&]h=[^&\s]|meshserver|serverid=|meshid|meshagent|"
                           r"tacticalrmm|tacticalagent|--api\b")


def is_candidate(text: str) -> bool:
    return bool(_CANDIDATE_RE.search(str(text or "")))


# value patterns masked in displayed command lines
_MASK_RES = (
    re.compile(r"(?<=[?&]k=)[^&\s\"']+"),                       # ScreenConnect instance key
    re.compile(r"(?i)(?<=--auth )\"?[^\s\"']+|(?<=--auth=)[^\s\"']+"),  # TacticalRMM token
    re.compile(r"(?i)(?<=MeshID=)[^\s\"';]+|(?<=MeshID: )[^\s\"';]+"),
)


# Hash conventions, stated in every record next to the value so stored copies keep their definition.
# instance_key_sha256 changed in v1.1.57 (was sha256 of the k= text): older stored values don't match.
INSTANCE_KEY_HASH_DEF = "sha256(decoded PUBLICKEYBLOB, cut to its declared bit length)"
TEXT_HASH_DEF = "sha256(UTF-8 text as found)"


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def canonical_key(value: str) -> tuple[bytes | None, dict[str, Any]]:
    """(complete key bytes or None, fields) for a ScreenConnect k= value."""
    text = str(value or "")
    for _ in range(5):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    text = re.sub(r"[^A-Za-z0-9+/=]", "", text.replace(" ", "+"))  # parse_qs turns '+' into ' '
    core = text.rstrip("=")
    try:
        data = base64.b64decode(core + "=" * (-len(core) % 4), validate=True)
    except ValueError:
        return None, {"instance_key_truncated": True}
    if len(data) >= 16 and data[0] == 0x06 and data[8:12] == b"RSA1":
        bits = int.from_bytes(data[12:16], "little")
        need = 20 + bits // 8
        if len(data) < need:
            return None, {"instance_key_truncated": True}
        return data[:need], {"instance_key_bits": bits}
    if not data:
        return None, {"instance_key_truncated": True}
    return data, {"instance_key_format": "unknown (not a PUBLICKEYBLOB)"}


def _key_fields(value: str) -> dict[str, Any]:
    data, fields = canonical_key(value)
    if data is not None:
        fields = {"instance_key_sha256": hashlib.sha256(data).hexdigest(),
                  "instance_key_hash_def": INSTANCE_KEY_HASH_DEF if "instance_key_bits" in fields
                  else "sha256(decoded k= bytes)", **fields}
    return fields


def _mask_value(match: re.Match[str], key: bool) -> str:
    value = unquote(match.group(0).strip(chr(34)))
    if key:
        fields = _key_fields(value)
        return f"[key sha256:{fields['instance_key_sha256'][:16]}]" if "instance_key_sha256" in fields \
            else "[key, cut by the sandbox]"
    return f"[sha256:{sha256_text(value)[:16]}]"


def mask(text: str) -> str:
    out = str(text or "")
    for index, pattern in enumerate(_MASK_RES):
        out = pattern.sub(lambda m, key=index == 0: _mask_value(m, key), out)
    return out


def _host_port(url: str) -> tuple[str | None, int | None]:
    try:
        parts = urlsplit(url if "://" in url else f"//{url}")
        return (parts.hostname.lower() if parts.hostname else None), parts.port
    except ValueError:
        return None, None


def _screenconnect(text: str) -> dict[str, Any] | None:
    thumb = _SC_THUMB_RE.search(text)
    config: dict[str, Any] = {}
    for match in _SC_QUERY_RE.finditer(text):
        params = {k.lower(): v[0] for k, v in parse_qs(match.group(1), keep_blank_values=True).items()}
        if "h" in params and ("k" in params or "e" in params):
            config = params
            break
    if not config and not thumb:
        return None
    if config and not thumb and not _SC_HINT_RE.search(text) and not {"e", "y", "k"} <= set(config):
        return None
    out: dict[str, Any] = {"tool": "screenconnect"}
    if config.get("h"):
        out["relay_host"] = config["h"].strip().lower()
    if config.get("p", "").isdigit():
        out["relay_port"] = int(config["p"])
    if config.get("s"):
        out["session_id"] = config["s"]
    if config.get("e"):
        out["session_type"] = config["e"]
    if config.get("k"):
        out.update(_key_fields(config["k"]))
    if thumb:
        out["instance_thumbprint"] = thumb.group(1).lower()
    return out


def _meshcentral(text: str) -> dict[str, Any] | None:
    found = {m.group(1).lower(): m.group(2) for m in _MESH_RE.finditer(text)}
    if "meshserver" not in found and "serverid" not in found:
        return None
    out: dict[str, Any] = {"tool": "meshcentral"}
    if found.get("meshserver"):
        out["server_url"] = found["meshserver"]
        out["relay_host"], port = _host_port(found["meshserver"])
        if port:
            out["relay_port"] = port
    if found.get("serverid"):
        out["server_id"] = found["serverid"].lower()
    if found.get("meshid"):
        out["mesh_id_sha256"] = sha256_text(found["meshid"])
        out["mesh_id_hash_def"] = TEXT_HASH_DEF
    if found.get("meshname"):
        out["mesh_name"] = found["meshname"]
    return {k: v for k, v in out.items() if v is not None}


def _tacticalrmm(text: str) -> dict[str, Any] | None:
    found = {m.group(1).lower(): m.group(2) for m in _TRMM_RE.finditer(text)}
    if "api" not in found or not (_TRMM_HINT_RE.search(text) or "auth" in found or "client-id" in found):
        return None
    out: dict[str, Any] = {"tool": "tacticalrmm", "api_url": found["api"]}
    out["relay_host"], port = _host_port(found["api"])
    if port:
        out["relay_port"] = port
    for key in ("client-id", "site-id", "agent-type"):
        if found.get(key):
            out[key.replace("-", "_")] = found[key]
    if found.get("auth"):
        out["auth_token_sha256"] = sha256_text(found["auth"])
        out["auth_token_hash_def"] = TEXT_HASH_DEF
    return {k: v for k, v in out.items() if v is not None}


_IDENTITY = ("relay_host", "instance_key_sha256", "instance_thumbprint", "session_id", "server_url", "server_id",
             "api_url")


_EVIDENCE_CAP = 3
_EVIDENCE_LEN = 300


def _absorb(target: dict[str, Any], config: dict[str, Any]) -> None:
    """Merge a record of the same instance: differing values go to <field>_variants."""
    for key, value in config.items():
        if key in ("tool", "sources", "evidence"):
            continue
        if target.get(key) in (None, value):
            target[key] = value
        else:
            variants = target.setdefault(f"{key}_variants", [])
            if value not in variants:
                variants.append(value)
    for source in config.get("sources") or []:
        if source not in target.setdefault("sources", []):
            target["sources"].append(source)
    for item in config.get("evidence") or []:
        if item not in target.setdefault("evidence", []) and len(target["evidence"]) < _EVIDENCE_CAP:
            target["evidence"].append(item)
    if target.get("instance_key_sha256"):
        target.pop("instance_key_truncated", None)


def parse(texts: Iterable[str | tuple[str, str] | tuple[str, str, str]]) -> list[dict[str, Any]]:
    """Configs found in command lines, service names, registry keys, file paths, ...  Items are
    strings, (source, string) or (source, string, field).  Records of one tool merge when they
    share an identity value and clash on nothing; ScreenConnect records with the same thumbprint
    always merge (differing values -> <field>_variants).  Each record lists its `sources` and up
    to 3 masked `evidence` lines.  A thumbprint with no h= anywhere stays a partial record with
    relay_host None."""
    results: list[dict[str, Any]] = []
    for item in texts:
        if isinstance(item, tuple):
            source, text, field = (tuple(item) + ("",))[:3]
        else:
            source, text, field = "", item, ""
        text = str(text or "")
        if not text:
            continue
        for parser in (_screenconnect, _meshcentral, _tacticalrmm):
            config = parser(text)
            if not config:
                continue
            config = {k: v for k, v in config.items() if v is not None}
            if source:
                config["sources"] = [source]
            line = mask(text)
            config["evidence"] = [{k: v for k, v in (("source", source), ("field", field),
                                                     ("text", line if len(line) <= _EVIDENCE_LEN
                                                      else line[:_EVIDENCE_LEN] + "…")) if v}]
            target = None
            for existing in results:
                if existing["tool"] != config["tool"]:
                    continue
                thumb = config.get("instance_thumbprint")
                if thumb and existing.get("instance_thumbprint") == thumb:
                    target = existing
                    break
                # otherwise merge only records that share an identity value and clash on nothing;
                # the unambiguous thumbprint-only case is folded in below
                if (any(existing.get(k) == config.get(k) for k in _IDENTITY if config.get(k))
                        and not any(existing.get(k) not in (None, v) for k, v in config.items()
                                    if k not in ("tool", "sources", "evidence"))):
                    target = existing
                    break
            if target is None:
                results.append({"tool": config["tool"]})
                target = results[-1]
            _absorb(target, config)
    # a thumbprint-only record folds into the ONE ScreenConnect config that has no thumbprint yet
    meta = {"tool", "sources", "evidence", "instance_thumbprint"}
    thumb_only = [r for r in results if r["tool"] == "screenconnect" and set(r) <= meta]
    open_configs = [r for r in results if r["tool"] == "screenconnect" and r not in thumb_only
                    and "instance_thumbprint" not in r]
    if len(thumb_only) == 1 and len(open_configs) == 1:
        _absorb(open_configs[0], thumb_only[0])
        results.remove(thumb_only[0])
    # records that gained the same thumbprint along the way are one instance
    merged: list[dict[str, Any]] = []
    for record in results:
        twin = next((m for m in merged if m["tool"] == "screenconnect" == record["tool"]
                     and record.get("instance_thumbprint")
                     and m.get("instance_thumbprint") == record["instance_thumbprint"]), None)
        if twin is None:
            merged.append(record)
        else:
            _absorb(twin, record)
    for record in merged:
        if record["tool"] == "screenconnect":
            record.setdefault("relay_host", None)
        for key in ("sources", "evidence"):
            if not record.get(key):
                record.pop(key, None)
    return merged
