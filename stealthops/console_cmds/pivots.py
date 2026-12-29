"""Console commands: pivots (reverse/record/ct/shodan/censys/urlscan/fp/case ...) and Shodan scans.

Mixed into console.ConsoleSession; handlers take (raw, parts, cmd) and return None
(not this command), _HANDLED or _Exit(code)."""

from __future__ import annotations

import threading
from typing import Any

from stealthops.console_parse import (
    _HANDLED,
    next_page,
    parse_pivot_command,
    parse_shodan_scan,
    shodan_scan_prompt_text,
)


_ACTIVITY = {
    "asn_as_sets": "Searching the RIPE database for as-sets and peers naming the ASN",
    "email_auth": "Reading mail authentication records",
    "dns_history": "Reading passive DNS history",
    "file_lookup": "Asking the malware sources (VirusTotal, MalwareBazaar, Hybrid Analysis, Triage)",
    "malware_contacts": "Collecting samples (VirusTotal, Hybrid Analysis, Triage, abuse.ch)",
    "similar_samples": "Searching for similar samples",
    "vt_relations_sweep": "Sweeping VirusTotal relationship pages",
    "registration_batches": "Reading WHOIS history and passive DNS",
    "comove": "Reading passive DNS history",
    "ns_comove": "Searching DNSDB for domains that changed name servers together",
    "censys_history_bulk": "Reading Censys histories",
    "malware_family": "Asking Malpedia",
    "threat_actor": "Asking Malpedia",
    "malpedia_sample": "Asking Malpedia",
    "vt_search": "Searching VirusTotal Intelligence",
    "wayback_urls": "Asking the Wayback Machine for archived URLs (often 25-60 s)",
}


class PivotCommandsMixin:
    def _cmd_pivot(self, raw: str, parts: list[str], cmd: str) -> Any:
        pivot = parse_pivot_command(parts, self.last_target)
        if pivot is None and cmd == "more":
            if not self.last_pivot:
                print("more: nothing to page (run reverse/record/ct/shodan/urlscan first)")
                print("")
                return _HANDLED
            pivot = next_page(self.last_pivot)
            if pivot is None:
                print("more: no further results")
                print("")
                return _HANDLED
        if pivot is not None:
            if isinstance(pivot, str):
                print(pivot)
                print("")
                return _HANDLED
            from stealthops.formatter import format_envelope
            svc = self._service()
            method, kwargs = pivot
            if method == "email_auth":   # live DNS: routed like the console's own lookups
                kwargs = dict(kwargs, mode=self.route_mode)
            from stealthops.runner import run_with_activity
            label = _ACTIVITY.get(method, method.replace("_", " "))
            try:
                pivot_result = run_with_activity(label, lambda: getattr(svc, method)(**kwargs))
            except KeyboardInterrupt:
                self._print_interrupted()
                return _HANDLED
            self.last_pivot.clear()
            self.last_pivot.update(method=method, kwargs=kwargs, result=pivot_result, shown_last=True)
            if self.emit_json:
                import json as _json
                print(_json.dumps(pivot_result, indent=2, default=str))
            else:
                print(format_envelope(pivot_result, self.use_color))
            print("")
            return _HANDLED

    def _cmd_shodan_scan(self, raw: str, parts: list[str], cmd: str) -> Any:
        scan_cmd = parse_shodan_scan(parts, self.last_target)
        if scan_cmd is not None:
            self._run_shodan_scan(scan_cmd)
            print("")
            return _HANDLED

    def _run_shodan_scan(self, scan_cmd) -> None:  # noqa: ANN001
        """shodan scan <target> [wait] / shodan scan status <id>: dry run, [y/N], submit, optional
        background wait (the prompt never blocks on a scan)."""
        import json as _json
        from stealthops.formatter import format_shodan_scan
        if isinstance(scan_cmd, str):
            print(scan_cmd)
            return
        svc = self._service()

        def _show(res: dict) -> None:
            print(_json.dumps(res, indent=2, default=str) if self.emit_json else format_shodan_scan(res, self.use_color))

        try:
            if scan_cmd["action"] == "status":
                _show(svc.shodan_scan_status(scan_cmd["scan_id"]))
                return
            plan = svc.shodan_scan(scan_cmd["target"], dry_run=True, include_cdn=scan_cmd["include_cdn"])
            if plan.get("error"):
                _show(plan)
                return
            print(shodan_scan_prompt_text(plan))
            answer = input("  Submit the scan? [y/N] ").strip().lower()
            if answer not in {"y", "yes"}:
                print("cancelled: nothing was sent")
                return
            result = svc.shodan_scan(scan_cmd["target"], _planned_ips=plan["plan"]["ips"])
        except KeyboardInterrupt:
            self._print_interrupted()
            return
        _show(result)
        scan_id = result.get("scan_id")
        if not scan_cmd["wait"] or result.get("error") or not scan_id:
            return
        print(f"[shodan] waiting for scan {scan_id} in the background; a notice appears when it is done")

        def _wait_scan() -> None:
            try:
                done = svc.shodan_scan_status(scan_id, wait=True, timeout=900)
            except Exception as exc:  # never kill the console from a worker
                self._post_notice(f"[shodan] scan {scan_id}: {type(exc).__name__}")
                return
            status = done.get("scan_status") or done.get("error") or "unknown"
            hosts = ((done.get("results") or {}).get("shodan") or {}).get("data", {}).get("hosts") or {}
            count = sum(len(h.get("services") or []) for h in hosts.values() if isinstance(h, dict))
            tail = f": {count} services on {len(hosts)} IP(s)" if status == "DONE" else ""
            self._post_notice(f"[shodan] scan {scan_id} {status}{tail} - 'shodan scan status {scan_id}' shows it")

        threading.Thread(target=_wait_scan, name=f"shodan-scan-{scan_id}", daemon=True).start()
