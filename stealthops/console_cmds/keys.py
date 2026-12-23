"""Console commands: API keys, provider status, persistent enrichment selection.

Mixed into console.ConsoleSession; handlers take (raw, parts, cmd) and return None
(not this command), _HANDLED or _Exit(code)."""

from __future__ import annotations

import functools
from typing import Any

from stealthops.console_parse import _HANDLED, shodan_account_line, spur_account_line, vt_account_line


def _report_keystore_errors(handler):  # noqa: ANN001, ANN201
    """keys.env could not be read or written: say so (nothing was changed) instead of crashing."""
    @functools.wraps(handler)
    def wrapped(self, raw, parts, cmd):  # noqa: ANN001, ANN202
        from stealthops.keystore import KeyStoreError
        try:
            return handler(self, raw, parts, cmd)
        except KeyStoreError as exc:
            print(f"error: {exc} (nothing was changed)")
            print("")
            return _HANDLED
    return wrapped


class KeyCommandsMixin:
    def _cmd_keys(self, raw: str, parts: list[str], cmd: str) -> Any:
        import os as _os
        if _os.environ.get("SERVER_MODE"):
            print("In SERVER_MODE — manage keys via the web UI at /settings")
            print("")
            return _HANDLED
        from stealthops.keystore import get_all as _ks_all
        _key_data = _ks_all()
        for line in self.enrichment_manager.format_provider_status_lines(use_color=self.use_color, key_data=_key_data):
            print(line)
        return _HANDLED

    @_report_keystore_errors
    def _cmd_set_key(self, raw: str, parts: list[str], cmd: str) -> Any:
        import os as _os
        if _os.environ.get("SERVER_MODE"):
            print("In SERVER_MODE — manage keys via the web UI at /settings")
            print("")
            return _HANDLED
        if len(parts) == 1:
            from stealthops.keystore import run_setup_wizard
            run_setup_wizard()
        elif len(parts) == 3:
            from stealthops.keystore import set_key as _ks_set, set_config as _ks_set_cfg, WIZARD_ORDER as _WO, _CONFIG_BY_NAME as _CFG
            provider_arg = parts[1].lower()
            if provider_arg in _CFG:
                if _ks_set_cfg(provider_arg, parts[2]):
                    print(f"config saved for {parts[1]}")
                else:
                    print(f"error: invalid value for '{parts[1]}'")
            elif provider_arg not in _WO:
                print(f"error: unknown provider or config '{parts[1]}'")
                known = list(_WO) + list(_CFG.keys())
                print(f"  known: {', '.join(known)}")
            elif _ks_set(provider_arg, parts[2]):
                print(f"key saved for {parts[1]}")
            else:
                print(f"error: could not save key for '{parts[1]}'")
        else:
            print("usage: set-key [provider key]")
        print("")
        return _HANDLED

    @_report_keystore_errors
    def _cmd_delete_key(self, raw: str, parts: list[str], cmd: str) -> Any:
        import os as _os
        if _os.environ.get("SERVER_MODE"):
            print("In SERVER_MODE — manage keys via the web UI at /settings")
            print("")
            return _HANDLED
        if len(parts) != 2:
            print("usage: delete-key <provider>")
            print("")
            return _HANDLED
        from stealthops.keystore import delete_key as _ks_del, delete_config as _ks_del_cfg, WIZARD_ORDER as _WO, _CONFIG_BY_NAME as _CFG
        provider_arg = parts[1].lower()
        if provider_arg in _CFG:
            _ks_del_cfg(provider_arg)
            print(f"config cleared for {parts[1]}")
            print("")
            return _HANDLED
        if provider_arg not in _WO:
            print(f"error: unknown provider or config '{parts[1]}'")
            known = list(_WO) + list(_CFG.keys())
            print(f"  known: {', '.join(known)}")
        elif _ks_del(provider_arg):
            from stealthops.keystore import _primary_env_var as _pev
            _var = _pev(provider_arg) or ""
            if _var and _os.environ.get(_var):
                print(f"key removed from keys.env for {parts[1]}; the {_var} environment variable supplies one, "
                      "so that is used now")
            else:
                print(f"key removed for {parts[1]}")
        else:
            print(f"error: could not remove key for '{parts[1]}'")
        print("")
        return _HANDLED

    def _cmd_providers(self, raw: str, parts: list[str], cmd: str) -> Any:
        import os as _os
        _key_data = None
        if not _os.environ.get("SERVER_MODE"):
            from stealthops.keystore import get_all as _ks_all
            _key_data = _ks_all()
        _shodan_line = None
        if self.enrichment_manager._keys.get("shodan"):
            try:  # free /api-info (cached 1 h): also sets the search / scan budgets from the account
                _accounts = self._service()._shodan_budget_sync()
                self._service()._shodan_scan_budget_sync(_accounts)
                _shodan_line = shodan_account_line(_accounts)
            except Exception:
                _shodan_line = None
        _vt_line = None
        if self.enrichment_manager._keys.get("virustotal"):
            try:  # free quota read (cached 10 min): also sets the VirusTotal budget from the keys
                self.enrichment_manager.ordered_keys("virustotal")
                from stealthops import budget
                _vt_line = vt_account_line(self.enrichment_manager.vt_accounts(fresh=True),
                                           budget.usage("virustotal").get("day", 0))
            except Exception:
                _vt_line = None
        _spur_line = None
        if self.enrichment_manager._keys.get("spur"):
            try:  # free /status read (cached 10 min)
                _spur_line = spur_account_line(self._service().spur_accounts())
            except Exception:
                _spur_line = None
        for line in self.enrichment_manager.format_provider_status_lines(use_color=self.use_color, key_data=_key_data):
            print(line)
        if _spur_line:
            print(_spur_line)
            if not (_vt_line or _shodan_line):
                print("")
        if _vt_line:
            print(_vt_line)
            if not _shodan_line:
                print("")
        if _shodan_line:
            print(_shodan_line)
            print("")
        return _HANDLED

    def _cmd_enrich(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) != 2:
            print("usage: enrich <all|off|provider,...>")
            print("")
            return _HANDLED
        self.enrich_selection = parts[1].strip().lower()
        resolved = self.enrichment_manager.resolve_requested(self.enrich_selection)
        print(f"enrichment selection: {self.enrich_selection}")
        print(f"resolved providers: {', '.join(resolved) if resolved else '-'}")
        print("")
        return _HANDLED
