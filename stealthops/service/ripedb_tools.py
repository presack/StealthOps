"""asn_as_sets: RIPE database leads for any ASN (mixed into StealthService).

Passive (RIPE database only, keyless).  RIPEstat lookups add the same block automatically as
`former_holder_hints` when an ASN has no holder (deleted aut-num); this tool runs it on request
for any ASN: as-sets that list it now or listed it in an earlier, dated revision (maintainer,
admin-c, organisation) and networks whose routing policy names it.  The full-text search only sees
current objects, so `candidates` (as-set names, maintainers, organisations or holder names) are
followed to the as-sets they maintain and those revisions are checked; when the aut-num is gone the
maintainers / registrant of the prefixes it announced longest are tried automatically (weaker leads).
"""

from __future__ import annotations

from typing import Any

from stealthops import entities as ent, noise


class RipeDbToolsMixin:
    def asn_as_sets(self, asn: str | int, fresh: bool = False,
                    candidates: list[str] | str | None = None) -> dict[str, Any]:
        """as-sets that list (or listed) AS<n>, with dated membership windows, their maintainer /
        contacts / organisation, and peers naming it in import / export policy (RIPE database).
        candidates: as-sets / maintainers / organisations / names to check even when no current
        object lists the ASN."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import ripedb
            text = str(asn or "").strip().upper().removeprefix("AS")
            if not text.isdigit() or not 0 < int(text) < 2 ** 32:
                return self._envelope("asn_as_sets", str(asn)[:40], error="give one ASN, e.g. AS64500")
            from stealthops.enrichment.providers import ripestat
            given = candidates.split(",") if isinstance(candidates, str) else list(candidates or [])
            given = [str(c).strip() for c in given if str(c).strip()][:ripedb.MAX_LEADS * 2]
            hints = ripedb.holder_hints(int(text), fresh=fresh, candidates=given,
                                        lead_fn=lambda: ripestat.asn_leads(int(text)))
            warnings = [hints.get("note") or ripedb.LEAD_NOTE]
            if hints.get("aut_num_elsewhere"):
                warnings.insert(0, hints["aut_num_note"])
            elif hints.get("registry_error") and hints.get("aut_num_deleted"):
                warnings.append(f"couldn't tell which registry holds AS{text} ({hints['registry_error']}): "
                                "\"deleted\" may mean it was never a RIPE number")
            for key in ("as_sets_error", "peers_error", "aut_num_error"):
                if hints.get(key):
                    warnings.append(f"partial: {key.removesuffix('_error').replace('_', ' ')}: {hints[key]}")
            for row in hints.get("leads_checked") or []:
                if row.get("error"):
                    warnings.append(f"lead {row['lead']}: {row['error']}")
            if hints.get("leads_checked") and not any(s.get("found_via") for s in hints.get("as_sets") or []):
                warnings.append("no as-set reached through the leads listed this ASN in any revision checked")
            if not hints.get("as_sets") and not hints.get("leads_checked"):
                warnings.append(ripedb.NO_PAST_SEARCH + ": give candidates= (as-set, maintainer, organisation "
                                "or holder name) to check their revisions")
            if hints.get("as_sets_not_checked"):
                warnings.append(f"{hints['as_sets_not_checked']} more as-sets mention it (not checked)")
            failed = all(hints.get(k) for k in ("as_sets_error", "peers_error"))
            entities = noise.tag_entities(ent.dedupe(ent.former_holder_entities(hints)), f"AS{text}", {})
            entry = {"ok": not failed, "class": "passive-third-party", "cached_at": None,
                     "error": hints.get("as_sets_error") if failed else None, "data": hints}
            return self._envelope("asn_as_sets", f"AS{text}", target_type="asn", results={"ripedb": entry},
                                  entities=entities, warnings=warnings)
        return self._safe("asn_as_sets", str(asn)[:40], run)
