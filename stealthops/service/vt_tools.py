"""StealthService mixin: VirusTotal relationships, file reports and sample downloads.

Methods move here unchanged from the old single-file service.py; the class is
assembled in stealthops/service/__init__.py.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Callable

from stealthops import budget, cache, entities as ent, evidence, noise
from stealthops.utils import redact, redact_obj, refang

from stealthops.service._common import (
    MAX_LIST_CAP,
    VT_DOWNLOAD_DEFAULT_BYTES,
    VT_DOWNLOAD_MAX_BYTES,
    _VT_BUDGET_HINT,
    _iso,
)


# Hosts named in file metadata (exiftool, installer properties, version-info strings).  Signer
# certificate blocks are skipped: their CA URLs are the same on every signed file.
_HOST_RE = re.compile(r"(?i)(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-]|\.\w)")
# Last labels that are also common file extensions (setup.zip, Client.app, run.sh).
_EXTENSION_TLDS = {"zip", "mov", "app", "sh", "py", "pl", "rs", "md", "cs", "ps", "so", "do", "bat", "exe", "dll",
                   "msi", "sys", "dat", "ini", "cfg", "log"}
_PRODUCT_NAMES = {"asp.net", "vb.net", "ado.net", "node.js", "vue.js"}
_METADATA_SOURCES = ("exiftool", "installer_info", "signature")
_SIGNER_KEYS = {"signers", "signers_details", "copyright"}


def _metadata_strings(payload: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []

    def walk(path: str, value: Any) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                if path.startswith("signature") and k in _SIGNER_KEYS:
                    continue
                walk(f"{path}.{k}", v)
        elif isinstance(value, list):
            for v in value:
                walk(path, v)
        elif isinstance(value, str) and value:
            out.append((path, value))

    for name in _METADATA_SOURCES:
        walk(name, payload.get(name))
    return out


def _metadata_entities(payload: dict[str, Any]) -> list[dict[str, Any]]:
    from stealthops import extract, psl
    found: list[dict[str, Any]] = []
    for path, text in _metadata_strings(payload):
        relation = f"named in file metadata ({path})"
        hits = extract.find_indicators(text)
        for url in hits["urls"]:
            found.append(ent._entity("url", url, "virustotal", relation))
        for ip in hits["ips"]:
            found.append(ent._entity("ip", ip, "virustotal", relation))
        for email in hits["emails"]:
            found.append(ent._entity("email", email, "virustotal", relation))
        emails = " ".join(hits["emails"])
        for host in _HOST_RE.findall(text):
            host = host.lower().rstrip(".")
            last = host.rsplit(".", 1)[-1]
            if last in _EXTENSION_TLDS or host in _PRODUCT_NAMES:
                continue
            if host in emails or not psl.has_known_suffix(host):
                continue
            found.append(ent._entity("domain", host, "virustotal", relation))
    return found


class VirusTotalToolsMixin:

    def _vt_call(self, fn: Callable[[str], dict[str, Any]]) -> dict[str, Any]:
        return self._keyed_call("virustotal", fn)

    def vt_relations(self, target: str, relationships: list[str] | str | None = None, limit: int = 10,
                     cursor: str | None = None, defang: bool = False, fresh: bool = False) -> dict[str, Any]:
        """VirusTotal relationships: files linked to a domain/IP, or infrastructure linked to a file hash."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import virustotal as vt
            self._refresh_keys()
            clean = refang(str(target or "").strip())
            kind, normalized = vt.target_kind(clean)
            if kind not in vt.RELATIONSHIPS:
                return self._envelope("vt_relations", clean, error="vt_relations_requires_domain_ip_or_hash")
            reason = self._skip_reason("virustotal", "domain" if kind == "file" else kind)
            if reason:
                return self._envelope("vt_relations", normalized, target_type=kind, error=reason)
            if isinstance(relationships, str):
                wanted = [r.strip() for r in relationships.split(",") if r.strip()]
            else:
                wanted = [str(r).strip() for r in relationships or [] if str(r).strip()]
            wanted = wanted or list(vt.DEFAULT_RELATIONSHIPS[kind])
            bad = [r for r in wanted if r not in vt.RELATIONSHIPS[kind]]
            if bad:
                return self._envelope("vt_relations", normalized, target_type=kind,
                                      error=f"unknown_relationship:{','.join(bad)}",
                                      valid_relationships=sorted(vt.RELATIONSHIPS[kind]))
            if cursor and len(wanted) != 1:
                return self._envelope("vt_relations", normalized, target_type=kind,
                                      error="cursor_needs_exactly_one_relationship")
            size = max(1, min(int(limit or 10), 40))
            results: dict[str, Any] = {}
            found: list[dict[str, Any]] = []
            warnings: list[str] = []
            for rel in wanted:
                cache_key = f"{kind}\x1f{normalized}\x1f{rel}\x1f{size}\x1f{cursor or ''}"
                hit = None if fresh else cache.get(cache_key, "vt:relations")
                cached_at = None
                if hit:
                    payload, fetched = hit
                    cached_at = _iso(fetched)
                else:
                    payload = self._vt_call(lambda key, rel=rel: vt.relations(normalized, rel, key, size, cursor))
                    payload = redact_obj(payload, self._secrets())
                    if not payload.get("error"):
                        cache.put(cache_key, "vt:relations", payload)
                error = payload.get("error")
                results[rel] = {"ok": not error, "class": "passive-third-party", "cached_at": cached_at,
                                "data": payload, "error": error}
                if error:
                    warnings.append(f"{rel}: {error}")
                    if error == "budget_exhausted":
                        warnings.append(_VT_BUDGET_HINT)
                        break
                    continue
                relation = payload.get("relation") or rel
                for item in payload.get("items") or []:
                    if item.get("type") == "resolution":
                        # The other side of the pair; VT keeps one date per pair (last resolved).
                        other = item.get("ip") if kind == "domain" else item.get("domain")
                        etype = ent.classify(str(other or ""))
                        if etype:
                            gui = "ip-address" if etype == "ip" else "domain"
                            item["link"] = f"https://www.virustotal.com/gui/{gui}/{other}"
                            found.append(ent._entity(etype, str(other), "virustotal", relation, link=item["link"],
                                                     last_seen=item.get("last_resolved")))
                        continue
                    value = item.get("sha256") or item.get("domain") or item.get("ip") or item.get("url")
                    etype = ent.classify(str(value or ""))
                    if not etype:
                        continue
                    found.append(ent._entity(etype, str(value), "virustotal", relation, link=item.get("link"),
                                             first_seen=item.get("first_submission")))
                if payload.get("next_cursor") and len(wanted) == 1:
                    warnings.append(f"more results: call again with cursor={payload['next_cursor']!r}")
                elif payload.get("next_cursor"):
                    warnings.append(f"{rel}: {payload.get('total')} in total; call with relationships=[{rel!r}] "
                                    f"and the cursor in its data to page")
            cdn = kind == "ip" and noise.cdn_for_ip(normalized, None, None)
            if cdn:
                warnings.append("CDN address: files that contact it, and names that resolve to it, say little "
                                "about any one site behind it")
            entities = noise.tag_entities(ent.dedupe(found), normalized if kind == "domain" else "",
                                          {"shared_infrastructure": bool(cdn)})
            return self._envelope("vt_relations", normalized, target_type=kind, results=results,
                                  entities=entities, warnings=warnings, defang=defang,
                                  quota={"virustotal": budget.snapshot("virustotal")}, cap=MAX_LIST_CAP,
                                  result_cap=size)
        return self._safe("vt_relations", target, run)

    def vt_file(self, file_hash: str, defang: bool = False, fresh: bool = False) -> dict[str, Any]:
        """VirusTotal file report for an MD5 / SHA-1 / SHA-256: detections, names, submission dates,
        PE (imphash), signer, exiftool / installer metadata, plus entities for hosts named in that
        metadata.  One VT call (shared budget), cached under vt:file."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import virustotal as vt
            self._refresh_keys()
            value = refang(str(file_hash or "").strip()).lower()
            if not vt.HASH_RE.match(value):
                return self._envelope("vt_file", file_hash, error="invalid_hash: give an MD5, SHA-1 or SHA-256")
            reason = self._skip_reason("virustotal", "domain")
            if reason:
                return self._envelope("vt_file", value, target_type="file", error=reason)
            hit = None if fresh else cache.get(value, "vt:file")
            cached_at = None
            if hit:
                payload, fetched = hit
                cached_at = _iso(fetched)
            else:
                payload = redact_obj(self._vt_call(lambda key: vt.file_report(value, key)), self._secrets())
                if not payload.get("error"):
                    cache.put(value, "vt:file", payload)
            error = payload.get("error")
            warnings: list[str] = []
            if error == "budget_exhausted":
                warnings.append(_VT_BUDGET_HINT)
            found: list[dict[str, Any]] = []
            if not error:
                sha = str(payload.get("sha256") or value)
                found.append(ent._entity("hash", sha, "virustotal", "file report", link=payload.get("link"),
                                         first_seen=payload.get("first_submission"),
                                         last_seen=payload.get("last_submission")))
                found.extend(_metadata_entities(payload))
                if payload.get("installer_info") is None and str(payload.get("type_tag") or "").lower() == "msi":
                    warnings.append("no MSI property data in VirusTotal's file object: hosts the installer "
                                    "connects to show up in vt_relations contacted_domains / contacted_ips")
            entities = noise.tag_entities(ent.dedupe(found), "", {})
            return self._envelope("vt_file", value, target_type="file",
                                  results={"virustotal": {"ok": not error, "class": "passive-third-party",
                                                          "cached_at": cached_at, "data": payload, "error": error}},
                                  entities=entities, warnings=warnings or None, defang=defang, error=error,
                                  quota={"virustotal": budget.snapshot("virustotal")}, result_cap=25)
        return self._safe("vt_file", file_hash, run)

    def vt_download(self, file_hash: str, max_bytes: int = VT_DOWNLOAD_DEFAULT_BYTES) -> dict[str, Any]:
        """Download a sample from VirusTotal into the evidence store (never returned, never executed).

        Contacts VirusTotal (and its Google Cloud Storage bucket) only, never the target.
        """
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import virustotal as vt
            self._refresh_keys()
            value = str(file_hash or "").strip().lower()
            if not vt.HASH_RE.match(value):
                return self._envelope("vt_download", file_hash, error="invalid_hash: give an MD5, SHA-1 or SHA-256")
            reason = self._skip_reason("virustotal", "domain")
            if reason:
                return self._envelope("vt_download", value, target_type="file", error=reason)
            if self.enforce_budgets:
                verdict = budget.check("virustotal_download")
                if not verdict.allowed:
                    return self._envelope("vt_download", value, target_type="file", error="budget_exhausted",
                                          quota={"virustotal_download": budget.snapshot("virustotal_download")})
            cap = max(1024, min(int(max_bytes or VT_DOWNLOAD_DEFAULT_BYTES), VT_DOWNLOAD_MAX_BYTES))
            got = self._vt_call(lambda key: vt.download(value, key, cap))
            if got.get("error"):
                return self._envelope("vt_download", value, target_type="file",
                                      error=str(redact(str(got["error"]), self._secrets())),
                                      warnings=[_VT_BUDGET_HINT] if got["error"] == "budget_exhausted" else None,
                                      quota={"virustotal": budget.snapshot("virustotal")})
            budget.record("virustotal_download")
            body: bytes = got["body"]
            digests = {"md5": hashlib.md5(body).hexdigest(), "sha1": hashlib.sha1(body).hexdigest(),
                       "sha256": hashlib.sha256(body).hexdigest()}
            if got["truncated"]:
                return self._envelope("vt_download", value, target_type="file",
                                      error=f"sample larger than max_bytes={cap}: nothing saved (raise max_bytes, "
                                            f"up to {VT_DOWNLOAD_MAX_BYTES})")
            if value not in digests.values():
                return self._envelope("vt_download", value, target_type="file",
                                      error="hash_mismatch: downloaded bytes don't match the requested hash; nothing saved")
            data: dict[str, Any] = {"requested_hash": value, **digests, "size": len(body),
                                    "link": f"https://www.virustotal.com/gui/file/{digests['sha256']}"}
            warnings = ["live malware sample: stored read-only with Mark-of-the-Web; never execute it, analyze only "
                        "in an isolated VM. Endpoint antivirus may quarantine the evidence file."]
            try:
                saved = evidence.save("vt_download", data["link"], body, digests["sha256"], False,
                                      {"source": "virustotal", "requested_hash": value, "md5": digests["md5"],
                                       "sha1": digests["sha1"], "size": len(body),
                                       "note": "malware sample from VirusTotal: never execute"})
                data["evidence"] = {"saved": True, "body_path": saved["body_path"],
                                    "record_path": saved["record_path"],
                                    "note": "stored read-only as .bin (marked as downloaded from the internet)"}
            except Exception as exc:
                return self._envelope("vt_download", value, target_type="file",
                                      error=f"evidence not saved: {str(exc)[:200]}")
            return self._envelope("vt_download", value, target_type="file",
                                  results={"virustotal": {"ok": True, "class": "passive-third-party", "cached_at": None,
                                                          "data": data, "error": None}},
                                  entities=[ent._entity("hash", digests["sha256"], "virustotal",
                                                        "sample downloaded to the evidence store", link=data["link"])],
                                  warnings=warnings,
                                  quota={"virustotal": budget.snapshot("virustotal"),
                                         "virustotal_download": budget.snapshot("virustotal_download")})
        return self._safe("vt_download", file_hash, run)
