"""StealthService mixin: VirusTotal relationships and sample downloads.

Methods move here unchanged from the old single-file service.py; the class is
assembled in stealthops/service/__init__.py.
"""

from __future__ import annotations

import hashlib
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
            if kind == "ip" and noise.cdn_for_ip(normalized, None, None):
                warnings.append("CDN address: files that contact it say little about any one site behind it")
            return self._envelope("vt_relations", normalized, target_type=kind, results=results,
                                  entities=ent.dedupe(found), warnings=warnings, defang=defang,
                                  quota={"virustotal": budget.snapshot("virustotal")}, cap=MAX_LIST_CAP,
                                  result_cap=size)
        return self._safe("vt_relations", target, run)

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
