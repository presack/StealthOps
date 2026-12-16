"""Remote-access tool configuration from command lines and service names.

Zero project imports, no network.  Sandbox reports (VirusTotal behaviour summaries)
show how an installer starts its agent; the arguments say which server the agent
belongs to.  `parse(texts)` returns one config per tool instance found:

- ScreenConnect / ConnectWise Control: relay host `h=`, port `p=`, session `s=`, and
  the instance public key `k=` as a SHA-256 (of the URL-decoded value as text, so two
  samples compare equal), plus the 16-hex instance thumbprint from the
  `ScreenConnect Client (<thumbprint>)` service/folder name.
- MeshCentral: `MeshServer` URL and `ServerID` (the server certificate hash, public);
  `MeshID` is an enrollment value: hashed.
- TacticalRMM: `--api` URL, `--client-id`, `--site-id`, `--agent-type`; `--auth` is an
  enrollment token: hashed, never returned.

`mask(text)` replaces those secret / bulky values inside a command line with
`[sha256:<first 16 hex>]` so the line itself can be shown.
"""

from __future__ import annotations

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


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def mask(text: str) -> str:
    out = str(text or "")
    for pattern in _MASK_RES:
        out = pattern.sub(lambda m: f"[sha256:{sha256_text(unquote(m.group(0).strip(chr(34))))[:16]}]", out)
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
        out["instance_key_sha256"] = sha256_text(config["k"])  # parse_qs already URL-decoded it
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
    return {k: v for k, v in out.items() if v is not None}


_IDENTITY = ("relay_host", "instance_key_sha256", "instance_thumbprint", "session_id", "server_url", "server_id",
             "api_url")


def parse(texts: Iterable[str | tuple[str, str]]) -> list[dict[str, Any]]:
    """Configs found in command lines, service names, registry keys, file paths, ...  Items are
    strings or (source, string) pairs; records of one tool merge unless a field clashes and list
    their `sources`.  A ScreenConnect thumbprint with no h= anywhere stays a partial record with
    relay_host None."""
    results: list[dict[str, Any]] = []
    for item in texts:
        source, text = item if isinstance(item, tuple) else ("", item)
        text = str(text or "")
        if not text:
            continue
        for parser in (_screenconnect, _meshcentral, _tacticalrmm):
            config = parser(text)
            if not config:
                continue
            config = {k: v for k, v in config.items() if v is not None}
            target = None
            for existing in results:
                # merge only records that share an identifying value and clash on nothing; the
                # unambiguous thumbprint-only case is folded in below
                if (existing["tool"] == config["tool"]
                        and any(existing.get(k) == config.get(k) for k in _IDENTITY if config.get(k))
                        and not any(existing.get(k) not in (None, v) for k, v in config.items() if k != "tool")):
                    target = existing
                    break
            if target is None:
                target = {"tool": config["tool"], "sources": []}
                results.append(target)
            target.update(config)
            if source and source not in target["sources"]:
                target["sources"].append(source)
    # a thumbprint-only record folds into the one ScreenConnect config that has no thumbprint yet
    thumb_only = [r for r in results if r["tool"] == "screenconnect" and set(r) <= {"tool", "sources",
                                                                                   "instance_thumbprint"}]
    open_configs = [r for r in results if r["tool"] == "screenconnect" and r not in thumb_only
                    and "instance_thumbprint" not in r]
    if len(thumb_only) == 1 and len(open_configs) == 1:
        open_configs[0]["instance_thumbprint"] = thumb_only[0]["instance_thumbprint"]
        open_configs[0]["sources"] += [s for s in thumb_only[0]["sources"] if s not in open_configs[0]["sources"]]
        results.remove(thumb_only[0])
    for record in results:
        if record["tool"] == "screenconnect":
            record.setdefault("relay_host", None)
        if not record["sources"]:
            del record["sources"]
    return results
