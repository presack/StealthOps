"""StealthService mixin: Local case store: open/close/list/show/tag/add, capture, export.

Methods move here unchanged from the old single-file service.py; the class is
assembled in stealthops/service/__init__.py.
"""

from __future__ import annotations

from typing import Any

from stealthops import cases, entities as ent, noise
from stealthops.utils import refang

from stealthops.service._common import DEFAULT_LIST_CAP, _host


class CaseToolsMixin:

    # ------------------------------------------------------------ Case store + export

    def _case(self, name: str | None) -> str | None:
        return cases.clean_name(name) if name else self._active_case

    def case_open(self, name: str, description: str | None = None) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            clean = cases.clean_name(name)
            if not clean:
                return self._envelope("case_open", name, error="case name: 1-80 letters, digits, spaces or . _ - : @ # ( ) +",
                                      route=self._LOCAL_ROUTE)
            info = cases.open_case(clean, description)
            self._active_case = clean
            return self._envelope("case_open", clean, target_type="case", route=self._LOCAL_ROUTE, case=info,
                                  warnings=["case is open: entities from every following result are added to it "
                                            "(tier suggested automatically; change it with case_tag, in the "
                                            "console `case tag`)"])
        return self._safe("case_open", name, run)

    @property
    def active_case(self) -> str | None:
        return self._active_case

    def case_capture(self, target: str, result: dict[str, Any]) -> int:
        """Add a console/CLI lookup result (core + enrichment) to the open case; returns the
        number of new entities (0 when no case is open).  Noise-tagged like an MCP lookup."""
        if not self._active_case or not isinstance(result, dict):
            return 0
        clean = refang(str(target or "").strip())
        host = _host(clean)
        found: list[dict[str, Any]] = []
        etype = ent.classify(clean)
        if etype:
            found.append(ent._entity(etype, host if etype == "domain" else clean, "lookup", "queried target"))
        dns = result.get("dns") or {}

        def add(value: Any, want: str, relation: str) -> None:
            text = str(value or "").strip().rstrip(".")
            if text and ent.classify(text) == want:  # skips null MX ("."), junk and private names
                found.append(ent._entity(want, text, "dns", relation))
        for rtype, key in (("A", "a"), ("AAAA", "aaaa")):
            for ip in dns.get(key) or []:
                add(ip, "ip", f"{host} {rtype}")
        for ns in dns.get("ns") or []:
            add(ns, "domain", f"nameserver of {host}")
        for mx in (result.get("mx") or {}).get("mx") or []:
            if isinstance(mx, dict):
                add(mx.get("host"), "domain", f"MX of {host}")
        mail_auth = result.get("email_auth")
        if isinstance(mail_auth, dict) and not mail_auth.get("skipped"):
            from stealthops import email_auth
            found.extend(email_auth.entities(mail_auth, host))
        providers = (result.get("enrichment") or {}).get("providers") or {}
        results = {}
        for name, payload in providers.items():
            if isinstance(payload, dict) and not str(payload.get("error") or "").startswith(
                    ("budget_exhausted", "missing_api_key", "unsupported_target_type")):
                found.extend(ent.extract(name, payload, exclude=[clean, host]))
                results[name] = {"ok": not payload.get("error"), "data": payload}
        kind = "ip" if etype == "ip" else "domain"
        entities = noise.tag_entities(ent.dedupe(found), host, noise.assess(host, kind, results))
        for item in entities:
            item.setdefault("tier", cases.suggest_tier(item))
        return cases.add_entities(self._active_case, entities, tool="console_lookup", target=clean)

    def case_close(self) -> dict[str, Any]:
        closed, self._active_case = self._active_case, None
        return self._envelope("case_close", closed, target_type="case", route=self._LOCAL_ROUTE,
                              case=cases.case_info(closed) if closed else None)

    def case_list(self) -> dict[str, Any]:
        return self._safe("case_list", None, lambda: self._envelope(
            "case_list", None, target_type="case", route=self._LOCAL_ROUTE, cases=cases.list_cases(),
            active_case=self._active_case))

    def case_show(self, name: str | None = None, tiers: list[str] | None = None, type: str | None = None,
                  include_noise: bool = True, offset: int = 0, limit: int = DEFAULT_LIST_CAP,
                  defang: bool = False) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            n = self._case(name)
            info = cases.case_info(n) if n else None
            if not info:
                return self._envelope("case_show", name, error="no such case (case_list shows them; case_open starts one)",
                                      route=self._LOCAL_ROUTE)
            rows = cases.get_entities(n, tiers, type, include_noise)
            return self._envelope("case_show", n, target_type="case", entities=rows, cap=limit, offset=offset,
                                  defang=defang, route=self._LOCAL_ROUTE, case=info)
        return self._safe("case_show", name, run)

    def case_tag(self, value: str, tier: str, type: str | None = None, note: str | None = None,
                 name: str | None = None) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            n = self._case(name)
            if not n or not cases.case_info(n):
                return self._envelope("case_tag", value, error="no open case: case_open first or pass name",
                                      route=self._LOCAL_ROUTE)
            t = str(tier or "").lower()
            if t not in cases.TIERS:
                return self._envelope("case_tag", value, error=f"tier must be one of {', '.join(cases.TIERS)}",
                                      route=self._LOCAL_ROUTE)
            changed = cases.set_tier(n, refang(str(value or "").strip()), t, type, (note or None) and str(note)[:500])
            if not changed:
                return self._envelope("case_tag", value, error="value is not in the case (case_add adds it)",
                                      route=self._LOCAL_ROUTE)
            return self._envelope("case_tag", value, target_type="case", route=self._LOCAL_ROUTE, updated=changed,
                                  case=cases.case_info(n))
        return self._safe("case_tag", value, run)

    def case_add(self, values: list[str] | str, tier: str | None = None, note: str | None = None,
                 relation: str | None = None, name: str | None = None) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            n = self._case(name)
            if not n or not cases.case_info(n):
                return self._envelope("case_add", None, error="no open case: case_open first or pass name",
                                      route=self._LOCAL_ROUTE)
            raw = values.replace(",", "\n").splitlines() if isinstance(values, str) else list(values or [])
            items, rejected = [], []
            for v in raw:
                v = refang(str(v).strip())
                etype = ent.classify(v) if v else None
                (items.append(ent._entity(etype, v, "analyst", relation or "added by analyst")) if etype
                 else rejected.append(v)) if v else None
            if tier and str(tier).lower() not in cases.TIERS:
                return self._envelope("case_add", None, error=f"tier must be one of {', '.join(cases.TIERS)}",
                                      route=self._LOCAL_ROUTE)
            added = cases.add_entities(n, items, tool="case_add")
            for e in items:
                if tier or note:
                    cases.set_tier(n, e["value"], str(tier or cases.suggest_tier(e)).lower(), e["type"], note)
            warnings = [f"not recognised as an indicator, skipped: {', '.join(rejected[:10])}"] if rejected else []
            return self._envelope("case_add", n, target_type="case", route=self._LOCAL_ROUTE, added=added,
                                  warnings=warnings, case=cases.case_info(n))
        return self._safe("case_add", None, run)

    def export(self, name: str | None = None, format: str = "json", tiers: list[str] | None = None,
               include_noise: bool = False, defang: bool = True) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            n = self._case(name)
            if not n or not cases.case_info(n):
                return self._envelope("export", name, error="no such case (case_list shows them)", route=self._LOCAL_ROUTE)
            fmt = str(format or "json").lower()
            if fmt not in ("json", "csv", "stix"):
                return self._envelope("export", n, error="format must be json, csv or stix", route=self._LOCAL_ROUTE)
            bad = [t for t in (tiers or []) if t not in cases.TIERS]
            if bad:
                return self._envelope("export", n, error=f"unknown tiers {bad}: use {', '.join(cases.TIERS)}",
                                      route=self._LOCAL_ROUTE)
            raw_values = fmt == "stix" or not defang   # STIX consumers need the real values
            info = cases.export(n, fmt, tiers or None, include_noise, None if raw_values else ent.defang)
            warnings = [] if not raw_values else [
                ("STIX bundles carry real (not defanged) values, as MISP / OpenCTI expect: "
                 if fmt == "stix" else "") + "values are NOT defanged: handle the file as live indicators"]
            not_exported = (info.get("stix") or {}).get("not_exported")
            if not_exported:
                warnings.append("no STIX observable for these entity types, left out: "
                                + ", ".join(f"{k} ({v})" for k, v in sorted(not_exported.items())))
            if not info["entity_count"]:
                warnings.append("nothing matched the tiers / noise filter: the file holds no entities")
            return self._envelope("export", n, target_type="case", route=self._LOCAL_ROUTE, export=info,
                                  warnings=warnings)
        return self._safe("export", name, run)
