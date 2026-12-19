"""dns_history: exact-name rows SOA can't crowd out, scope/rrset_limit/rrtype on the query,
rdata as a list, and every DNSDB HTTP query counted against the budget."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, unquote, urlparse

from conftest import make_response
from helpers import TARGET_DOMAIN
from stealthops import budget

TXT_WITH_COMMA = "v=spf1 include:_spf.mail.example ~all, legacy"


def _row(rrtype: str, rdata: list[str], last: int, name: str = TARGET_DOMAIN) -> dict:
    return {"rrname": f"{name}.", "rrtype": rrtype, "rdata": rdata, "count": 3,
            "time_first": last - 86400, "time_last": last}


# Like the real case: SOA serial churn sorts first and makes up most of the exact name's rrsets.
NAME_ROWS = ([_row("SOA", [f"ns1.dns-host.example. admin.example. {2026000000 + i} 3600 600 86400 300"], 1800000000 - i)
              for i in range(29)]
             + [_row("A", ["192.0.2.10", "192.0.2.11"], 1790000000), _row("A", ["192.0.2.12"], 1780000000),
                _row("A", ["198.51.100.20"], 1700000000),
                _row("NS", ["ada.ns.cloudflare.com.", "bob.ns.cloudflare.com."], 1789000000),
                _row("NS", ["ns1.registrar-park.example.", "ns2.registrar-park.example."], 1650000000),
                _row("MX", ["10 mx.mail.example."], 1600000000),
                _row("TXT", [f'"{TXT_WITH_COMMA}"'], 1785000000), _row("TXT", ['"google-site-verification=abc"'], 1600000001),
                _row("HTTPS", ['1 . alpn="h2"'], 1788000000),
                _row("AAAA", ["2001:db8::1"], 1787000000), _row("AAAA", ["2001:db8::2"], 1500000000)])
SUB_ROWS = [_row("A", ["203.0.113.5"], 1790000000, f"www.{TARGET_DOMAIN}"),
            _row("A", ["203.0.113.6"], 1790000000, f"mail.{TARGET_DOMAIN}")]


def _saf(rows: list[dict]) -> str:
    return "\n".join([json.dumps({"cond": "begin"})] + [json.dumps({"obj": r}) for r in rows]
                     + [json.dumps({"cond": "succeeded"})])


def responder(m, url, kw):  # noqa: ANN001
    path = unquote(urlparse(url).path)
    limit = int(parse_qs(urlparse(url).query).get("limit", ["10000"])[0])
    if "/regex/rrnames/" in path:
        return make_response(url, 200, _saf([{"rrname": r["rrname"], "rrtype": "A"} for r in SUB_ROWS]),
                             content_type="application/x-ndjson")
    if "/lookup/rrset/name/*." in path:
        rrtype = path.rsplit("/", 1)[1]
        rows = [r for r in SUB_ROWS + NAME_ROWS if r["rrtype"] == rrtype]
        return make_response(url, 200, _saf(rows[:limit]), content_type="application/x-ndjson")
    if f"/lookup/rrset/name/{TARGET_DOMAIN}/" in path:
        rrtype = path.rsplit("/", 1)[1]
        rows = [r for r in NAME_ROWS if rrtype == "ANY" or r["rrtype"] == rrtype]
        return make_response(url, 200, _saf(rows[:limit]), content_type="application/x-ndjson")
    return make_response(url, 404, {})


def _dnsdb(out: dict) -> dict:
    return out["results"]["dnsdb"]["data"]


class TestExactName:
    def test_soa_never_crowds_out_rows(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = responder
        out = svc_keyed.dns_history(TARGET_DOMAIN, scope="name")
        assert len(netjail.calls) == 1
        assert int(parse_qs(urlparse(netjail.calls[0].url).query)["limit"][0]) >= 1000  # one query, plenty of rows
        d = _dnsdb(out)
        assert d["rrset_count"] == 11 and {r["rrtype"] for r in d["rrsets"]} == {"A", "NS", "MX", "TXT", "HTTPS", "AAAA"}
        assert out["dropped"] == {"SOA": 29} and not any("limited to" in w for w in out["warnings"])
        assert [r["last_seen"] for r in d["rrsets"]] == sorted((r["last_seen"] for r in d["rrsets"]), reverse=True)

    def test_limit_reported_and_raisable(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = responder
        out = svc_keyed.dns_history(TARGET_DOMAIN, scope="name", rrset_limit=5)
        d = _dnsdb(out)
        assert d["rrset_count"] == 5 and d["rrsets_not_returned"] == 6
        assert any("limited to 5 (6 more not returned)" in w for w in out["warnings"])
        full = _dnsdb(svc_keyed.dns_history(TARGET_DOMAIN, scope="name", rrset_limit=200))
        assert full["rrset_count"] == 11  # options have their own cache entry

    def test_rrtype_filters_the_query(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = responder
        out = svc_keyed.dns_history(TARGET_DOMAIN, scope="name", rrtype="NS,MX")
        assert sorted(urlparse(c.url).path.rsplit("/", 1)[1] for c in netjail.calls) == ["MX", "NS"]
        assert {r["rrtype"] for r in _dnsdb(out)["rrsets"]} == {"NS", "MX"}
        assert out["entities"] and all(e["type"] != "ip" for e in out["entities"])


class TestRdataList:
    def test_rdata_is_the_provider_list(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = responder
        out = svc_keyed.dns_history(TARGET_DOMAIN, scope="both", rrset_limit=50)
        d = _dnsdb(out)
        for row in d["rrsets"] + d["subdomain_rrsets"]:
            assert isinstance(row["rdata"], list) and isinstance(row["rdata_text"], str)
        txt = next(r for r in d["rrsets"] if r["rrtype"] == "TXT" and "spf1" in r["rdata"][0])
        assert txt["rdata"] == [f'"{TXT_WITH_COMMA}"']  # one value, its ", " intact
        two = next(r for r in d["rrsets"] if r["rdata"] == ["192.0.2.10", "192.0.2.11"])
        assert two["rdata_text"] == "192.0.2.10, 192.0.2.11"
        ips = {e["value"] for e in out["entities"] if e["type"] == "ip"}
        assert {"192.0.2.10", "192.0.2.11"} <= ips  # multi-value rows give one entity per address


class TestQueriesCounted:
    def test_every_http_query_counts(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = responder
        out = svc_keyed.dns_history(TARGET_DOMAIN)  # both: name + Flex + A/AAAA/CNAME wildcard
        assert len(netjail.calls) == 5 and _dnsdb(out)["calls_made"] == 5
        assert budget.usage("dnsdb")["day"] == 5
        svc_keyed.dns_history(TARGET_DOMAIN)  # cached: nothing sent, nothing counted
        assert len(netjail.calls) == 5 and budget.usage("dnsdb")["day"] == 5
        svc_keyed.dns_history(TARGET_DOMAIN, scope="subdomains")
        assert len(netjail.calls) == 9 and budget.usage("dnsdb")["day"] == 9

    def test_invalid_scope(self, svc_keyed) -> None:  # noqa: ANN001
        assert "invalid_scope" in svc_keyed.dns_history(TARGET_DOMAIN, scope="everything")["error"]


class TestHeavySoaChurn:
    def test_full_answer_retried_at_maximum(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        churn = [_row("SOA", [f"ns1.dns-host.example. admin.example. {i} 3600 600 86400 300"], 1800000000 - i)
                 for i in range(1500)]
        monkeypatch.setattr(__import__(__name__), "NAME_ROWS", churn + NAME_ROWS[29:])
        netjail.responder = responder
        out = svc_keyed.dns_history(TARGET_DOMAIN, scope="name", rrset_limit=100)
        limits = [int(parse_qs(urlparse(c.url).query)["limit"][0]) for c in netjail.calls]
        assert limits == [1000, 10000] and budget.usage("dnsdb")["day"] == 2
        assert _dnsdb(out)["rrset_count"] == 11 and out["dropped"] == {"SOA": 1500}
        assert not any("maximum" in w for w in out["warnings"])

    def test_library_mode_never_summarizes(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = responder
        svc_keyed.max_result_bytes = None
        import stealthops.service as s
        old = s.MAX_RESULT_BYTES
        try:
            s.MAX_RESULT_BYTES = 100  # any real result is "too big" for an AI context
            out = svc_keyed.dns_history(TARGET_DOMAIN, scope="name")
        finally:
            s.MAX_RESULT_BYTES = old
        assert not out.get("summary") and isinstance(_dnsdb(out)["rrsets"], list)


class TestSubdomainPart:
    def test_subdomain_limit_and_hit(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = responder
        out = svc_keyed.dns_history(TARGET_DOMAIN, scope="subdomains", subdomain_limit=2)
        limits = {int(parse_qs(urlparse(c.url).query)["limit"][0]) for c in netjail.calls}
        assert limits == {2} and _dnsdb(out)["subdomain_limit_hit"] is True
        assert any("subdomain query returned its limit of 2" in w for w in out["warnings"])
        roomy = svc_keyed.dns_history(TARGET_DOMAIN, scope="subdomains", subdomain_limit=200)
        assert not _dnsdb(roomy).get("subdomain_limit_hit") and _dnsdb(roomy)["subdomain_limit"] == 200

    def test_timeout_retried_once_then_partial_warning(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        import requests
        attempts = []

        def flaky(m, url, kw):  # noqa: ANN001
            path = unquote(urlparse(url).path)
            if path.endswith(f"*.{TARGET_DOMAIN}/AAAA"):
                attempts.append(kw.get("timeout"))
                if len(attempts) == 1:  # how requests reports a timeout during the body download
                    raise requests.exceptions.ConnectionError("HTTPSConnectionPool(host='dnsdb.example', "
                                                              "port=443): Read timed out.")
                raise requests.exceptions.ReadTimeout("Read timed out. (read timeout=30)")
            return responder(m, url, kw)
        netjail.responder = flaky
        out = svc_keyed.dns_history(TARGET_DOMAIN)
        assert len(attempts) == 2 and attempts[1] != attempts[0]  # one retry, longer timeout
        assert any("partial: subdomain query AAAA timed out (after one retry)" in w for w in out["warnings"])
        assert _dnsdb(out)["subdomain_rrsets"]  # the A/CNAME rows still came back
        assert _dnsdb(out)["calls_made"] == 6  # the retry is a query too

    def test_timeout_then_success(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        import requests
        failed = []

        def once(m, url, kw):  # noqa: ANN001
            if unquote(urlparse(url).path).endswith(f"*.{TARGET_DOMAIN}/A") and not failed:
                failed.append(1)
                raise requests.exceptions.ReadTimeout("Read timed out.")
            return responder(m, url, kw)
        netjail.responder = once
        out = svc_keyed.dns_history(TARGET_DOMAIN)
        assert not any("partial" in w for w in out["warnings"])
        assert {r["rrname"].rstrip(".") for r in _dnsdb(out)["subdomain_rrsets"]} == {f"www.{TARGET_DOMAIN}",
                                                                                     f"mail.{TARGET_DOMAIN}"}


class TestRotatingHttps:
    def test_https_versions_folded(self) -> None:
        from stealthops.enrichment.providers import dnsdb
        rows = [{"rrname": "evil-target.example.", "rrtype": "HTTPS", "count": 1, "time_first": 1700000000 + i * 1000,
                 "time_last": 1700000000 + i * 1000,
                 "rdata": [f'1 . alpn="h3,h2" ipv4hint=203.0.113.10 ech="AEX{i}abc+/=="']} for i in range(5)]
        rows.append({"rrname": "evil-target.example.", "rrtype": "A", "count": 9, "time_first": 1600000000,
                     "time_last": 1700009000, "rdata": ["203.0.113.10"]})
        folded = dnsdb._fold_rotating(rows)
        assert len(folded) == 2
        https = next(r for r in folded if r["rrtype"] == "HTTPS")
        assert https["_versions"] == 5 and https["count"] == 5
        assert https["time_first"] == 1700000000 and https["time_last"] == 1700004000
        assert https["rdata"] == ['1 . alpn="h3,h2" ipv4hint=203.0.113.10 ech=<rotating key>']
        preview = dnsdb._row_preview(https)
        assert preview["versions"] == 5 and preview["rdata_text"].startswith("[5 versions, newest shown]")
        # a single HTTPS rrset stays as it is
        assert dnsdb._fold_rotating(rows[:1]) == rows[:1]
