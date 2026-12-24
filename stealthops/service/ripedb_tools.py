"""asn_as_sets: RIPE database leads for any ASN (mixed into StealthService).

Passive (RIPE database only, keyless).  RIPEstat lookups add the same block automatically as
`former_holder_hints` when an ASN has no holder (deleted aut-num); this tool runs it on request
for any ASN: as-sets that list it now or listed it in an earlier, dated revision (maintainer,
admin-c, organisation) and networks whose routing policy names it.
"""

from __future__ import annotations

from typing import Any

from stealthops import entities as ent, noise


class RipeDbToolsMixin:
    def asn_as_sets(self, asn: str | int, fresh: bool = False) -> dict[str, Any]:
        """as-sets that list (or listed) AS<n>, with dated membership windows, their maintainer /
        contacts / organisation, and peers naming it in import / export policy (RIPE database)."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import ripedb
            text = str(asn or "").strip().upper().removeprefix("AS")
            if not text.isdigit() or not 0 < int(text) < 2 ** 32:
                return self._envelope("asn_as_sets", str(asn)[:40], error="give one ASN, e.g. AS64500")
            hints = ripedb.holder_hints(int(text), fresh=fresh)
            warnings = [ripedb.LEAD_NOTE]
            for key in ("as_sets_error", "peers_error", "aut_num_error"):
                if hints.get(key):
                    warnings.append(f"partial: {key.removesuffix('_error').replace('_', ' ')}: {hints[key]}")
            if hints.get("as_sets_not_checked"):
                warnings.append(f"{hints['as_sets_not_checked']} more as-sets mention it (not checked)")
            failed = all(hints.get(k) for k in ("as_sets_error", "peers_error"))
            entities = noise.tag_entities(ent.dedupe(ent.former_holder_entities(hints)), f"AS{text}", {})
            entry = {"ok": not failed, "class": "passive-third-party", "cached_at": None,
                     "error": hints.get("as_sets_error") if failed else None, "data": hints}
            return self._envelope("asn_as_sets", f"AS{text}", target_type="asn", results={"ripedb": entry},
                                  entities=entities, warnings=warnings)
        return self._safe("asn_as_sets", str(asn)[:40], run)
