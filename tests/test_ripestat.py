"""RIPEstat for IPs: registration, route objects, origin history, GeoLite, leased-space heuristic."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from conftest import make_response
from stealthops.enrichment.providers import ripestat

IP = "198.51.100.7"


def _day(days_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT00:00:00")


def _rec(*pairs: tuple[str, str]) -> list[dict]:
    return [{"key": k, "value": v} for k, v in pairs]


def _answers(holder: str, route_created_days: int, current_since_days: int) -> dict[str, dict]:
    now = _day(0)
    return {
        "prefix-overview": {"resource": "198.51.100.0/24", "announced": True,
                            "asns": [{"asn": 64500, "holder": holder}]},
        "whois": {"authorities": ["ripe"], "records": [
            _rec(("inetnum", "198.51.0.0 - 198.51.255.255"), ("netname", "EXAMPLE-BIG"), ("org", "ORG-EX1-RIPE"),
                 ("country", "GB"), ("source", "RIPE")),
            _rec(("inetnum", "198.51.100.0 - 198.51.100.255"), ("netname", "EXAMPLE-HOSTING-NET"),
                 ("descr", "Example Hosting Ltd"), ("country", "GB"), ("status", "ASSIGNED PA"),
                 ("mnt-by", "EXAMPLE-MNT"), ("created", "2015-01-01T00:00:00Z"),
                 ("geofeed", "https://geo.example/feed.csv"), ("source", "RIPE")),
        ], "irr_records": [
            _rec(("route", "198.51.100.0/24"), ("origin", "AS64500"), ("mnt-by", "OTHER-MNT"),
                 ("created", _day(route_created_days) + "Z"), ("source", "RIPE")),
            _rec(("route", "198.51.100.0/24"), ("descr", "Proxy-registered route object"), ("origin", "AS64500"),
                 ("created", _day(3) + "Z"), ("source", "MIRROR")),
        ]},
        "routing-history": {"query_endtime": now, "by_origin": [
            {"origin": "64500", "prefixes": [{"prefix": "198.51.100.0/24", "timelines": [
                {"starttime": _day(current_since_days), "endtime": now}]}]},
            {"origin": "64501", "prefixes": [{"prefix": "198.51.100.0/24", "timelines": [
                {"starttime": _day(900), "endtime": _day(400)}, {"starttime": _day(380), "endtime": _day(200)}]}]},
            {"origin": "64999", "prefixes": [{"prefix": "192.0.0.0/3", "timelines": [
                {"starttime": "2007-01-01T00:00:00", "endtime": "2007-01-05T00:00:00"}]}]},
        ]},
        "maxmind-geo-lite": {"located_resources": [{"locations": [{"country": "AE", "city": ""}]}]},
        "abuse-contact-finder": {"abuse_contacts": ["abuse@hosting.example"]},
    }


def _serve(netjail, answers: dict) -> None:  # noqa: ANN001
    def responder(method, url, kw):  # noqa: ANN001, ANN202
        endpoint = url.split("/data/", 1)[1].split("/", 1)[0]
        assert "sourceapp=stealthops" in url
        return make_response(url, 200, {"data": answers[endpoint]})
    netjail.responder = responder


class TestRipestatIp:
    def test_registration_routes_history_geo(self, netjail) -> None:  # noqa: ANN001
        _serve(netjail, _answers("OTHERNET - Other Networks", 40, 60))
        out = ripestat.run(IP, None)
        assert out["calls_made"] == 5 and len(netjail.calls) == 5
        assert out["networks"][0]["name"] == "EXAMPLE-HOSTING-NET"  # most specific first
        assert out["registrant"] == "Example Hosting Ltd"  # words, not the ORG- handle
        assert out["geofeed_url"] == "https://geo.example/feed.csv"
        assert out["route_objects"][0]["proxy_registered"] is True
        assert out["current_origins"] == [64500] and out["abuse_contacts"] == ["abuse@hosting.example"]
        hist = out["origin_history"]
        assert hist[0]["origin"] == "64500" and hist[0]["current"]
        assert [h["origin"] for h in hist] == ["64500", "64501"]  # the /3 leak is dropped
        assert out["geolite_country"] == "AE" and "GeoLite says AE, registration says GB" in out["country_disagreement"]
        assert "ripestat ip=198.51.100.7" in ripestat.summary(out)

    def test_leased_space_flag(self, netjail) -> None:  # noqa: ANN001
        _serve(netjail, _answers("OTHERNET - Other Networks", 40, 60))
        out = ripestat.run(IP, None)
        assert out["possible_leased_space"] is True
        joined = " | ".join(out["leasing_signals"])
        assert "does not match the registered organization" in joined
        assert "current origin AS first seen 60 days ago" in joined
        assert "a different origin AS" in joined and "route object created 40 days ago" in joined
        assert "lessee rarely appears" in out["leasing_note"]

    def test_own_long_standing_space_not_flagged(self, netjail) -> None:  # noqa: ANN001
        answers = _answers("EXHOST - Example Hosting Ltd", 3000, 3000)
        answers["routing-history"]["by_origin"] = answers["routing-history"]["by_origin"][:1]
        _serve(netjail, answers)
        out = ripestat.run(IP, None)
        assert "possible_leased_space" not in out and not out.get("leasing_signals")

    def test_partial_errors_and_other_targets(self, netjail) -> None:  # noqa: ANN001
        answers = _answers("OTHERNET", 40, 60)

        def responder(method, url, kw):  # noqa: ANN001, ANN202
            endpoint = url.split("/data/", 1)[1].split("/", 1)[0]
            if endpoint == "routing-history":
                return make_response(url, 504, {})
            return make_response(url, 200, {"data": answers[endpoint]})
        netjail.responder = responder
        out = ripestat.run(IP, None)
        assert out["origin_history_error"] and out["networks"]
        assert ripestat.run("evil-target.example", None)["error"] == "unsupported_target_type:domain"

    def test_spec_covers_ip(self) -> None:
        from stealthops.enrichment import PROVIDER_SPECS
        assert PROVIDER_SPECS["ripestat"].target_types == ("ip", "asn")
