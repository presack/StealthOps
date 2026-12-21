"""Shared test values and helpers (imported by several feature test files)."""

from __future__ import annotations

import json

TARGET_DOMAIN = "evil-target.example"
TARGET_IP = "149.112.112.112"  # ordinary public IP (TEST-NET ranges are short-circuited); never actually contacted

# Fake keys: long and distinctive so a substring hit can't be a coincidence.
# Fake keys: long and distinctive so a substring hit can't be a coincidence.
FAKE_KEYS = {
    "SHODAN_API_KEY": "FAKESHODANkey0123456789abcdef",
    "VIEWDNS_API_KEY": "FAKEVIEWDNSkey0123456789abcd",
    "MXTOOLBOX_API_KEY": "FAKEMXTOOLBOXkey0123456789ab",
    "IPINFO_API_KEY": "FAKEIPINFOtoken0123456789abc",
    "VIRUSTOTAL_API_KEY": "FAKEVIRUSTOTALkey0123456789a",
    "ABUSEIPDB_API_KEY": "FAKEABUSEIPDBkey0123456789ab",
    "URLSCAN_API_KEY": "FAKEURLSCANkey0123456789abcd",
    "GREYNOISE_API_KEY": "FAKEGREYNOISEkey0123456789ab",
    "OTX_PLACEHOLDER": "unused",
    "ALIENVAULT_API_KEY": "FAKEALIENVAULTkey0123456789a",
    "SPUR_API_KEY": "FAKESPURkey0123456789abcdefg",
    "CENSYS_API_KEY": "FAKECENSYSkey0123456789abcde",
    "DNSDB_API_KEY": "FAKEDNSDBkey0123456789abcdef",
    "SECURITYTRAILS_API_KEY": "FAKESECTRAILSkey0123456789ab",
    "DNSDUMPSTER_API_KEY": "FAKEDNSDUMPSTERkey0123456789",
}
SECRET_VALUES = [v for k, v in FAKE_KEYS.items() if k != "OTX_PLACEHOLDER"]


def assert_no_secrets(blob: str) -> None:
    leaked = [v for v in SECRET_VALUES if v in blob]
    assert not leaked, f"API key(s) leaked into output: {leaked}"


def _saf(rows):  # noqa: ANN001
    lines = [{"cond": "begin"}] + [{"obj": r} for r in rows] + [{"cond": "succeeded"}]
    return "\n".join(json.dumps(x) for x in lines)


def _row(name, first=1700000000, last=1790000000, rrtype="NS", rdata="ns1.host.example."):  # noqa: ANN001
    return {"rrname": name + ".", "rrtype": rrtype, "rdata": [rdata], "time_first": first, "time_last": last, "count": 3}


def _banner(ip=TARGET_IP, port=443, ts="2026-11-01T00:00:00.000000", title="Panel", html_hash=111, title_hash=222,
            fav=333, jarm="2ad2ad0002ad2ad0002ad2ad2ad2ad" + "e" * 32, server="nginx"):  # noqa: ANN001
    return {"ip_str": ip, "port": port, "transport": "tcp", "timestamp": ts, "hostnames": [f"panel.{TARGET_DOMAIN}"],
            "domains": [TARGET_DOMAIN], "org": "Example Hosting", "asn": "AS64500", "location": {"country_code": "NL"},
            "product": "nginx", "http": {"title": title, "status": 200, "server": server, "html_hash": html_hash,
                                         "title_hash": title_hash, "headers_hash": 9, "favicon": {"hash": fav}},
            "ssl": {"jarm": jarm, "cert": {"fingerprint": {"sha256": "ab" * 32}, "subject": {"CN": f"panel.{TARGET_DOMAIN}"}}}}


def _wait(s, out):  # noqa: ANN001
    import time
    for _ in range(100):
        if out["job"]["status"] == "done":
            return out
        time.sleep(0.05)
        out = s.bulk_status(out["job"]["id"])
    raise AssertionError("job never finished")


def app_page(app) -> str:  # noqa: ANN001
    import inspect
    from starlette.requests import Request
    route = next(r for r in app.routes if getattr(r, "path", "") == "/" and "GET" in r.methods)
    scope = {"type": "http", "method": "GET", "path": "/", "query_string": b"", "client": ("127.0.0.1", 5000),
             "headers": []}
    params = inspect.signature(route.endpoint).parameters
    kwargs = {"request": Request(scope)} if "request" in params else {}
    resp = _run_endpoint(route.endpoint(**kwargs))
    return resp.body.decode() if hasattr(resp, "body") else str(resp)


def _run_endpoint(result):  # noqa: ANN001, ANN202
    """Call result of a route endpoint: async handlers return a coroutine, plain ones the response."""
    import asyncio
    import inspect
    return asyncio.run(result) if inspect.isawaitable(result) else result


def is_read_only(path) -> bool:  # noqa: ANN001
    """No write permission bit set.  os.access() says writable for root whatever the mode bits,
    which broke these checks in containers / CI run as root; on Windows the read-only attribute
    clears the write bits too."""
    import os
    import stat
    return not (os.stat(path).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
