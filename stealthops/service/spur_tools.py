"""spur_tag: Spur's profile of a VPN / proxy service (mixed into StealthService).

Passive (Spur only, 1 query; cached a week).  Tag names come from a Spur lookup's
`tunnels[].operator` and `client_proxies` (e.g. PROTON_VPN, NEXUS_PROXY) or Spur's tag list.
"""

from __future__ import annotations

from typing import Any

from stealthops import cache
from stealthops.service._common import _iso

TAG_TTL = 7 * 86400


class SpurToolsMixin:
    def spur_tag(self, tag: str, fresh: bool = False) -> dict[str, Any]:
        """Spur's profile of one VPN / proxy service tag: categories (commercial VPN, residential
        proxy, ...), callback proxy, no-log, protocols, platforms, resellers, size (IPs, ASNs,
        countries it is seen in)."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import spur
            self._refresh_keys()
            name = str(tag or "").strip().upper().replace(" ", "_")
            if not name or not all(c.isalnum() or c in "_-" for c in name):
                return self._envelope("spur_tag", str(tag)[:80],
                                      error="give one Spur tag, e.g. PROTON_VPN or NEXUS_PROXY")
            hit = None if fresh else cache.get(name.lower(), "spur:tag", ttl=TAG_TTL)
            cached_at = None
            if hit:
                payload, cached_at = hit[0], _iso(hit[1])
            else:
                def call(key: str) -> dict[str, Any]:
                    profile, error, _ = spur.tag_info(name, key, use_cache=not fresh)
                    return {"profile": profile} if profile else {"error": error or "unexpected_answer"}
                payload = self._keyed_call("spur", call)
                if payload.get("error") == "unknown_tag":
                    return self._envelope("spur_tag", name, error="unknown_tag",
                                          warnings=[f"Spur has no tag {name}: tag names look like PROTON_VPN, "
                                                    "NEXUS_PROXY, TOR_PROXY"])
                if not payload.get("error"):
                    cache.put(name.lower(), "spur:tag", payload)
            if payload.get("error"):
                return self._envelope("spur_tag", name, error=payload["error"],
                                      results={"spur": {"ok": False, "class": "passive-third-party",
                                                        "cached_at": None, "error": payload["error"], "data": {}}})
            data = dict(payload["profile"])
            data["link"] = f"https://app.spur.us/search?q={name}"
            return self._envelope("spur_tag", name, results={"spur": {
                "ok": True, "class": "passive-third-party", "cached_at": cached_at, "error": None, "data": data}})
        return self._safe("spur_tag", str(tag)[:80], run)
