"""Console commands: queries and recall: last/full/reload, all, m365, vtrel, provider shortcuts, targets.

Mixed into console.ConsoleSession; handlers take (raw, parts, cmd) and return None
(not this command), _HANDLED or _Exit(code)."""

from __future__ import annotations

import re
from typing import Any

from stealthops import cache as _cache_module
from stealthops.console_parse import _HANDLED
from stealthops.core_ops import StealthQueryEngine
from stealthops.enrichment import PROVIDER_ALIASES
from stealthops.runner import execute_enrichment_only
from stealthops.utils import refang

_FILE_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")


class LookupCommandsMixin:
    def _cmd_last(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) == 1:
            print(f"last target: {self.last_target or '-'}")
            print("")
            return _HANDLED
        if len(parts) == 2 and parts[1].lower() == "clear":
            self.last_target = ""
            print("last target cleared")
            print("")
            return _HANDLED
        print("usage: last [clear]")
        print("")
        return _HANDLED

    def _cmd_full(self, raw: str, parts: list[str], cmd: str) -> Any:
        if self.last_pivot.get("shown_last") and self.last_pivot.get("result"):
            from stealthops.formatter import format_envelope
            print(format_envelope(self.last_pivot["result"], self.use_color, full=True))
            print("")
            return _HANDLED
        if not self.last_target or self.last_target not in self.session_history:
            print("no query results in this session — run a query first")
            print("")
            return _HANDLED
        from stealthops.formatter import colorize_report, format_cli_report
        data = self.session_history[self.last_target]
        print(colorize_report(format_cli_report(data, full=True), self.use_color))
        print("")
        return _HANDLED

    def _cmd_reload(self, raw: str, parts: list[str], cmd: str) -> Any:
        if not self.last_target:
            print("no previous query — run a query first")
            print("")
            return _HANDLED
        target = self.last_target
        try:
            rc, _result = self._run_query(target, fresh=True)
        except KeyboardInterrupt:
            self._print_interrupted()
            return _HANDLED
        if rc == 0 and _result:
            self.last_target = target
            self._store_result(target, _result)
            self.session_history.pop(target, None)
            self.session_history[target] = _result
            self._capture(target, _result)
            if len(self.session_history) > 10:
                del self.session_history[next(iter(self.session_history))]
        print("")
        return _HANDLED

    def _cmd_all(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) == 2:
            target = refang(parts[1])
        elif len(parts) == 1 and self.last_target:
            target = self.last_target
            print(f"[notice] using last target: {target}")
        elif len(parts) == 1:
            print("usage: all <target>  (or run a target first, then type 'all')")
            print("")
            return _HANDLED
        else:
            print("usage: all [target]")
            print("")
            return _HANDLED
        try:
            rc, _enrich = execute_enrichment_only(self.enrichment_manager, target, "all-enabled", self.emit_json, use_color=self.use_color, passive_only=self.query_engine.config.passive_only, use_cache=True, fresh=True)
        except KeyboardInterrupt:
            self._print_interrupted()
            return _HANDLED
        if rc == 0:
            self.last_target = target
            if _enrich and target in self.session_history:
                stored_enrich = self.session_history[target].setdefault("enrichment", {
                    "enabled": True, "selection": [], "resolved": [], "skipped": [], "providers": {},
                })
                stored_enrich["enabled"] = True
                stored_enrich.setdefault("providers", {}).update(_enrich.get("providers", {}))
                for key in ("selection", "resolved"):
                    bucket = stored_enrich.setdefault(key, [])
                    for item in _enrich.get(key, []):
                        if item not in bucket:
                            bucket.append(item)
        print("")
        return _HANDLED

    def _cmd_query(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) < 2:
            print("usage: query <target>")
            print("")
            return _HANDLED
        target = refang(parts[1])
        _cache_hit = _cache_module.get(target, self._core_scope())
        if _cache_hit is not None:
            _cached_data = self._show_cached(target, _cache_hit)
            self.last_target = target
            self.session_history.pop(target, None)
            self.session_history[target] = _cached_data
            self._capture(target, _cached_data)
            if len(self.session_history) > 50:
                del self.session_history[next(iter(self.session_history))]
            print("")
            return _HANDLED
        try:
            rc, _result = self._run_query(target)
        except KeyboardInterrupt:
            self._print_interrupted()
            return _HANDLED
        if rc == 0 and _result:
            self.last_target = target
            self._store_result(target, _result)
            self.session_history.pop(target, None)
            self.session_history[target] = _result
            self._capture(target, _result)
            if len(self.session_history) > 50:
                del self.session_history[next(iter(self.session_history))]
        elif rc == 0:
            self.last_target = target
        print("")
        return _HANDLED

    def _cmd_m365(self, raw: str, parts: list[str], cmd: str) -> Any:
        raw_target = refang(parts[1]) if len(parts) > 1 else (self.last_target or "")
        if not raw_target:
            print("usage: m365 <domain|email|url>")
            print("")
            return _HANDLED
        tenant_domain = raw_target.strip()
        if "@" in tenant_domain and "://" not in tenant_domain:
            tenant_domain = tenant_domain.rsplit("@", 1)[1]
        tenant_domain = StealthQueryEngine._normalize_lookup_target(tenant_domain).strip(".").lower()
        if not tenant_domain or StealthQueryEngine._is_ip(tenant_domain) or StealthQueryEngine._as_asn_num(tenant_domain):
            print("m365: needs a domain (or an email/URL containing one)")
            print("")
            return _HANDLED
        try:
            tenant_result = self.query_engine.tenant_lookup(tenant_domain)
        except KeyboardInterrupt:
            self._print_interrupted()
            return _HANDLED
        except Exception as exc:
            print(f"error: {exc}")
            print("")
            return _HANDLED
        if self.emit_json:
            import json as _json
            print(_json.dumps(tenant_result, indent=2))
        else:
            from stealthops.cloud_tenant import format_lines as _tenant_lines
            from stealthops.formatter import colorize_report
            print(colorize_report(
                "\n".join([f"=== CLOUD TENANT ===  [{tenant_domain}]"] + _tenant_lines(tenant_result)),
                self.use_color,
            ))
        print("")
        return _HANDLED

    def _cmd_vtrel(self, raw: str, parts: list[str], cmd: str) -> Any:
        from stealthops.formatter import format_vt_relations
        svc = self._service()
        try:
            if cmd == "vtrel":
                vt_target = refang(parts[1]) if len(parts) > 1 else (self.last_target or "")
                if not vt_target:
                    print("usage: vtrel <domain|ip|hash> [relationship ...]")
                    print("")
                    return _HANDLED
                vt_result = svc.vt_relations(vt_target, parts[2:] or None, limit=10)
            elif cmd == "vtfile":
                if len(parts) < 2:
                    print("usage: vtfile <md5|sha1|sha256> [behaviour|full]")
                    print("")
                    return _HANDLED
                wants = {p.lower() for p in parts[2:]}
                mode: bool | str = "full" if "full" in wants else bool(
                    wants & {"behaviour", "behavior", "beh", "b", "sandbox"})
                vt_result = svc.vt_file(refang(parts[1]), behaviour=mode)
            else:
                if len(parts) < 2:
                    print("usage: vtdl <md5|sha1|sha256>")
                    print("")
                    return _HANDLED
                from stealthops import evidence as _evidence
                answer = input(f"Download LIVE MALWARE sample {parts[1]} from VirusTotal into "
                               f"{_evidence.root()}? (stored read-only, never run) [y/N] ").strip().lower()
                if answer not in {"y", "yes"}:
                    print("cancelled")
                    print("")
                    return _HANDLED
                vt_result = svc.vt_download(parts[1])
        except KeyboardInterrupt:
            self._print_interrupted()
            return _HANDLED
        if self.emit_json:
            import json as _json
            print(_json.dumps(vt_result, indent=2, default=str))
        else:
            print(format_vt_relations(vt_result, self.use_color))
        print("")
        return _HANDLED

    def _cmd_provider_shortcut(self, raw: str, parts: list[str], cmd: str) -> Any:
        provider_cmd = PROVIDER_ALIASES.get(cmd)
        if provider_cmd == "virustotal" and len(parts) == 2 and _FILE_HASH_RE.match(refang(parts[1])):
            return self._cmd_vtrel(raw, ["vtfile", parts[1]], "vtfile")  # vt <hash> = file report
        if provider_cmd:
            if len(parts) == 2:
                target = refang(parts[1])
            elif len(parts) == 1 and self.last_target:
                target = self.last_target
                print(f"[notice] using last target: {target}")
            elif len(parts) == 1:
                print(f"usage: {cmd} <target>  (or run a target first, then use {cmd})")
                print("")
                return _HANDLED
            else:
                print(f"usage: {cmd} [target]")
                print("")
                return _HANDLED
            try:
                rc, _enrich = execute_enrichment_only(self.enrichment_manager, target, provider_cmd, self.emit_json, use_color=self.use_color, passive_only=self.query_engine.config.passive_only, use_cache=True, fresh=True)
            except KeyboardInterrupt:
                self._print_interrupted()
                return _HANDLED
            if rc == 0:
                self.last_target = target
                if _enrich and target in self.session_history:
                    stored_enrich = self.session_history[target].setdefault("enrichment", {
                        "enabled": True, "selection": [], "resolved": [], "skipped": [], "providers": {},
                    })
                    stored_enrich["enabled"] = True
                    stored_enrich.setdefault("providers", {}).update(_enrich.get("providers", {}))
                    for key in ("selection", "resolved"):
                        bucket = stored_enrich.setdefault(key, [])
                        for item in _enrich.get(key, []):
                            if item not in bucket:
                                bucket.append(item)
            print("")
            return _HANDLED

    def _cmd_target_query(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) == 1 and _FILE_HASH_RE.match(refang(raw)):
            # a hash isn't a DNS name: every malware source with a key, side by side
            return self._cmd_pivot(raw, ["file", refang(raw)], "file")
        shorthand_target = refang(raw)
        if shorthand_target != raw:
            print(f"→ Refanged: {shorthand_target}")
        if shorthand_target:
            _cache_hit = _cache_module.get(shorthand_target, self._core_scope())
            if _cache_hit is not None:
                _cached_data = self._show_cached(shorthand_target, _cache_hit)
                self.last_target = shorthand_target
                self.session_history.pop(shorthand_target, None)
                self.session_history[shorthand_target] = _cached_data
                self._capture(shorthand_target, _cached_data)
                if len(self.session_history) > 50:
                    del self.session_history[next(iter(self.session_history))]
                print("")
                return _HANDLED
            try:
                rc, _result = self._run_query(shorthand_target)
            except KeyboardInterrupt:
                self._print_interrupted()
                return _HANDLED
            if rc == 0 and _result:
                self.last_target = shorthand_target
                self._store_result(shorthand_target, _result)
                self.session_history.pop(shorthand_target, None)
                self.session_history[shorthand_target] = _result
                self._capture(shorthand_target, _result)
                if len(self.session_history) > 50:
                    del self.session_history[next(iter(self.session_history))]
            elif rc == 0:
                self.last_target = shorthand_target
            print("")
            return _HANDLED

        print("unknown command. type 'help'")
        print("")
