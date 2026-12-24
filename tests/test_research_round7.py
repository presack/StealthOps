"""Research round 7 (v1.1.79 retest): otx_pulse focus on large pulses, OTX entity vs indicator
cursors, RIPE as-sets that no longer list a deleted ASN.  Synthetic values only."""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

from conftest import make_response

PID = "0123456789abcdef01234567"
FOCUS = "198.51.100.7"


def _otx(netjail, rows: list[dict]) -> None:  # noqa: ANN001
    def responder(method, url, kw):  # noqa: ANN001, ANN202
        parsed = urlparse(url)
        if "otx.alienvault.com" not in url:
            return make_response(url, 404, {})
        if parsed.path.endswith("/indicators"):
            q = parse_qs(parsed.query)
            page, limit = int(q["page"][0]), int(q["limit"][0])
            part = rows[(page - 1) * limit: page * limit]
            return make_response(url, 200, {"count": len(rows), "results": part,
                                            "next": "x" if page * limit < len(rows) else None})
        return make_response(url, 200, {"id": PID, "name": "synthetic", "author": {"username": "a"},
                                        "indicators": []})
    netjail.responder = responder


def _row(value: str, kind: str) -> dict:
    return {"indicator": value, "type": kind, "created": "2026-01-02T00:00:00"}


def _big_pulse(total: int, at: int) -> list[dict]:
    rows = [_row(f"203.0.{(i // 250) % 250}.{i % 250 + 1}", "IPv4") for i in range(total)]
    rows[at] = _row(FOCUS, "IPv4")
    return rows


class TestFocusOnLargePulses:
    def test_reads_every_page_by_default(self, svc_keyed, netjail):  # noqa: ANN001
        _otx(netjail, _big_pulse(14640, 12400))      # page 25 of 500
        focus = svc_keyed.otx_pulse(PID, focus=FOCUS)["results"]["otx"]["data"]["focus"]
        assert focus["focus_match"] == "direct" and focus["indicators_checked"] > 12000

    def test_stopped_early_is_not_a_negative(self, svc_keyed, netjail):  # noqa: ANN001
        _otx(netjail, _big_pulse(14640, 12400) + [_row("c2.evil-target.example", "hostname")])
        out = svc_keyed.otx_pulse(PID, focus=FOCUS, focus_max_pages=2)
        focus = out["results"]["otx"]["data"]["focus"]
        assert focus["focus_match"] == "not_found_in_checked" and not focus["complete"]
        assert focus["indicators_checked"] == 1000 and focus["focus_resume_page"] == 3
        assert "hint" not in focus and "dns_candidates" not in focus
        assert out["focus_resume_page"] == 3 and any("focus_start_page=3" in w for w in out["warnings"])
        # resuming finds it
        more = svc_keyed.otx_pulse(PID, focus=FOCUS, focus_start_page=3)
        assert more["results"]["otx"]["data"]["focus"]["focus_match"] == "direct"

    def test_resumed_check_without_match_stays_partial(self, svc_keyed, netjail):  # noqa: ANN001
        _otx(netjail, [_row(f"h{i}.evil-target.example", "hostname") for i in range(1200)])
        focus = svc_keyed.otx_pulse(PID, focus=FOCUS, focus_start_page=2)["results"]["otx"]["data"]["focus"]
        assert focus["focus_match"] == "not_found_in_checked" and focus["complete"]

    def test_console_pages_option(self) -> None:
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(["otx", "pulse", PID, f"focus={FOCUS}", "pages=80", "start=3"]) == (
            "otx_pulse", {"pulse_id": PID, "focus": FOCUS, "focus_max_pages": 80, "focus_start_page": 3})


class TestEntityAndIndicatorCursors:
    ROWS = ([_row(f"https://h{i}.evil-target.example/p", "URL") for i in range(420)]
            + [_row(f"http://{FOCUS}/x", "URL")]
            + [_row(f"h{i}.evil-target.example", "hostname") for i in range(420, 700)])

    def _all_entities(self, svc, limit: int) -> list[tuple[str, str]]:  # noqa: ANN001
        seen: list[tuple[str, str]] = []
        kwargs: dict = {"limit": limit}
        for _ in range(100):
            out = svc.otx_pulse(PID, **kwargs)
            seen += [(e["type"], e["value"]) for e in out["entities"]]
            if out.get("next_offset") is not None:
                kwargs["offset"] = out["next_offset"]
            elif out.get("next_indicator_offset") is not None:
                kwargs.update(indicator_offset=out["next_indicator_offset"], offset=0)
            else:
                return seen
        raise AssertionError("paging never ended")

    def test_large_page_loses_no_entities(self, svc_keyed, netjail):  # noqa: ANN001
        _otx(netjail, self.ROWS)
        first = svc_keyed.otx_pulse(PID, limit=500)
        assert first["entity_count"] > 500 and first["next_offset"] is not None
        assert first["next_indicator_offset"] == 500
        assert "host of URL" in first["entities"][0]["relation"]          # URL hosts come first
        big = self._all_entities(svc_keyed, 500)
        small = self._all_entities(svc_keyed, 100)
        assert ("ip", FOCUS) in big
        assert len(big) == len(small) and set(big) == set(small)

    def test_console_more_follows_both_cursors(self) -> None:
        from stealthops.console_parse import next_page
        last = {"method": "otx_pulse", "kwargs": {"pulse_id": PID, "limit": 500}}
        assert next_page(dict(last, result={"next_offset": 500, "next_indicator_offset": 500}))[1]["offset"] == 500
        method, kwargs = next_page(dict(last, result={"next_offset": None, "next_indicator_offset": 500}))
        assert kwargs["indicator_offset"] == 500 and kwargs["offset"] == 0


# -- RIPE: as-sets that no longer list a deleted ASN -------------------------------------------------

def _attrs(*pairs: tuple[str, str]) -> dict:
    return {"objects": {"object": [{"attributes": {"attribute": [{"name": n, "value": v} for n, v in pairs]}}]}}


def _doc(otype: str, key: str) -> dict:
    return {"doc": {"strs": [{"str": {"name": "object-type", "value": otype}},
                             {"str": {"name": "lookup-key", "value": key}}]}}


def _ripe_past_member(netjail, routing: bool = True) -> None:  # noqa: ANN001
    """AS64512 has no aut-num; AS-LEADSET (mnt-by LEADEXAMPLE-MNT) listed it in revisions 1-2 only."""
    revisions = {
        1: _attrs(("as-set", "AS-LEADSET"), ("members", "AS64512"), ("mnt-by", "LEADEXAMPLE-MNT")),
        2: _attrs(("as-set", "AS-LEADSET"), ("members", "AS64512, AS64513"), ("mnt-by", "LEADEXAMPLE-MNT")),
        3: _attrs(("as-set", "AS-LEADSET"), ("descr", "empty"), ("mnt-by", "LEADEXAMPLE-MNT")),
    }

    def responder(method, url, kw):  # noqa: ANN001, ANN202
        parsed = urlparse(url)
        q = parse_qs(parsed.query)
        if "fulltextsearch" in url:
            text = q["q"][0]
            docs = []
            if text.startswith('"Lead Example"'):   # company suffix dropped from "Lead Example OU"
                docs = [_doc("mntner", "LEADEXAMPLE-MNT"), _doc("mntner", "UNRELATED-MNT"),
                        _doc("as-set", "AS-OTHER")]
            return make_response(url, 200, {"result": {"numFound": len(docs), "docs": docs}})
        if parsed.hostname == "rest.db.ripe.net":
            path = parsed.path
            if path.endswith("/search.json"):
                if q.get("inverse-attribute") == ["mnt-by"] and q["query-string"][0] == "LEADEXAMPLE-MNT" \
                        and q["type-filter"] == ["as-set"]:
                    return make_response(url, 200, {"objects": {"object": [
                        {"type": "as-set", "primary-key": {"attribute": [{"name": "as-set", "value": "AS-LEADSET"}]}}]}})
                return make_response(url, 404, {"errormessages": {}})
            if "/aut-num/" in path:
                return make_response(url, 404, {"errormessages": {}})
            if path.endswith("/as-set/AS-LEADSET/versions"):
                return make_response(url, 200, {"versions": {"version": [
                    {"revision": 1, "date": "2022-05-19T10:00:00Z", "operation": "ADD/UPD"},
                    {"revision": 2, "date": "2023-01-02T10:00:00Z", "operation": "ADD/UPD"},
                    {"revision": 3, "date": "2024-09-24T10:00:00Z", "operation": "ADD/UPD"}]}})
            if "/as-set/AS-LEADSET/versions/" in path:
                return make_response(url, 200, revisions[int(path.rsplit("/", 1)[1])])
            if path.endswith("/as-set/AS-LEADSET"):
                return make_response(url, 200, revisions[3])
            return make_response(url, 404, {"errormessages": {}})
        if "stat.ripe.net" in url:
            endpoint = url.split("/data/", 1)[1].split("/", 1)[0]
            if endpoint == "routing-history" and routing:
                return make_response(url, 200, {"data": {"by_origin": [{"origin": "64512", "prefixes": [
                    {"prefix": "192.0.2.0/24", "timelines": [{"starttime": "2022-06-01T00:00:00",
                                                              "endtime": "2024-09-01T00:00:00"}]},
                    {"prefix": "0.0.0.0/0", "timelines": [{"starttime": "2020-01-01T00:00:00",
                                                           "endtime": "2025-01-01T00:00:00"}]}]}]}})
            if endpoint == "whois":
                return make_response(url, 200, {"data": {"records": [[
                    {"key": "inetnum", "value": "192.0.2.0 - 192.0.2.255"},
                    {"key": "netname", "value": "LEAD-NET"},
                    {"key": "mnt-by", "value": "RIPE-NCC-HM-MNT"},
                    {"key": "mnt-by", "value": "LEADEXAMPLE-MNT"}]], "irr_records": []}})
            return make_response(url, 200, {"data": {}})
        return make_response(url, 404, {})
    netjail.responder = responder


class TestPastAsSetMembers:
    def test_candidate_as_set_gives_window(self, svc, netjail):  # noqa: ANN001
        _ripe_past_member(netjail, routing=False)
        out = svc.asn_as_sets("AS64512", candidates=["AS-LEADSET"])
        sets = out["results"]["ripedb"]["data"]["as_sets"]
        assert sets[0]["as_set"] == "AS-LEADSET" and sets[0]["found_via"] == "candidate AS-LEADSET"
        assert sets[0]["member_windows"] == [{"from": "2022-05-19", "from_revision": 1, "to": "2024-09-24",
                                              "to_revision": 3}]
        assert any("found via candidate" in e["relation"] for e in out["entities"])

    def test_name_candidate_reaches_maintainer(self, svc, netjail):  # noqa: ANN001
        _ripe_past_member(netjail, routing=False)
        data = svc.asn_as_sets("AS64512", candidates="Lead Example OU")["results"]["ripedb"]["data"]
        assert [s["as_set"] for s in data["as_sets"]] == ["AS-LEADSET"]
        lead = data["leads_checked"][0]
        assert lead["kind"] == "name" and lead["via"]["maintainers"] == ["LEADEXAMPLE-MNT"]
        assert lead["as_sets_listing_it"] == 1

    def test_automatic_leads_from_announced_prefixes(self, svc, netjail):  # noqa: ANN001
        _ripe_past_member(netjail)
        data = svc.asn_as_sets("AS64512")["results"]["ripedb"]["data"]
        hit = data["as_sets"][0]
        assert hit["as_set"] == "AS-LEADSET" and hit["lead_strength"] == "weak"
        assert "LEADEXAMPLE-MNT" in hit["found_via"] and "192.0.2.0/24" in hit["found_via"]
        assert not any(r["lead"].startswith("RIPE-NCC") for r in data["leads_checked"])
        # the /0 leak is never followed
        assert not any("0.0.0.0" in str(c.url) for c in netjail.calls if "whois" in c.url)

    def test_ip_origin_rows_use_the_address_registration(self, netjail, isolated_env):  # noqa: ANN001
        from stealthops.enrichment.providers import ripestat
        _ripe_past_member(netjail, routing=False)
        out = {"ip": "192.0.2.10", "origin_history": [
            {"origin": "64512", "first_seen": "2023-02-01T00:00:00", "last_seen": "2023-06-01T00:00:00"},
            {"origin": "64512", "first_seen": "2025-02-01T00:00:00", "last_seen": "2025-06-01T00:00:00"}],
               "networks": [{"range": "192.0.2.0 - 192.0.2.255", "maintainers": "LEADEXAMPLE-MNT"}]}
        ripestat._annotate_origins(out)
        first, later = out["origin_history"]
        assert first["origin_holder_hints"][0].startswith("AS-LEADSET (mnt-by LEADEXAMPLE-MNT, 2022-05-19-2024-09-24")
        assert "can't see past revisions" in later["origin_holder_hints"][0]
        assert "LEADEXAMPLE-MNT" in later["origin_holder_hints"][0]

    def test_wording_without_leads(self) -> None:
        from stealthops.enrichment.providers import ripedb
        text = ripedb.no_hint_text({})
        assert "no current as-set lists it" in text and "listed this ASN in this period" not in text

    def test_lead_helpers_and_console(self) -> None:
        from stealthops.enrichment.providers import ripedb
        assert ripedb.name_token("Lead Example OU") == "Lead Example"
        assert ripedb.name_token("Example Networks Ltd.") == "Example Networks"
        assert [ripedb.lead_kind(x) for x in ("AS-LEADSET", "AS64500:AS-X", "ORG-EX1-RIPE", "lead-mnt", "Lead Co")] == [
            "as-set", "as-set", "organisation", "maintainer", "name"]
        assert ripedb.RIR_MNT_RE.search("RIPE-NCC-HM-MNT") and not ripedb.RIR_MNT_RE.search("LEADEXAMPLE-MNT")
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(["as-sets", "AS64512", "via=AS-LEADSET,lead-mnt"]) == (
            "asn_as_sets", {"asn": "AS64512", "candidates": ["AS-LEADSET", "lead-mnt"]})
