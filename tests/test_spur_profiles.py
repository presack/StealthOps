"""Spur: full context fields, service (tag) profiles, flags, view, entities, bulk, spur_tag, balance."""

from __future__ import annotations

import pytest

from conftest import make_response

IP = "1.0.0.1"
ENTRY = "198.51.100.7"

CONTEXT = {
    "ip": IP, "as": {"number": 64500, "organization": "Example Hosting"}, "organization": "Example Hosting",
    "infrastructure": "DATACENTER", "location": {"city": "Stockholm", "country": "SE"},
    "services": ["OPENVPN", "IPSEC"],
    "client": {"behaviors": ["FILE_SHARING"], "count": 12, "countries": 3, "spread": 4724209,
               "proxies": ["NEXUS_PROXY"], "types": ["DESKTOP", "MOBILE"],
               "concentration": {"city": "Fairless Hills", "state": "Pennsylvania", "country": "US", "density": 0.58}},
    "risks": ["TUNNEL", "CALLBACK_PROXY"],
    "tunnels": [{"anonymous": True, "operator": "PROTON_VPN", "type": "VPN", "entries": [ENTRY]}],
}
TAGS = {
    "PROTON_VPN": {"tag": "PROTON_VPN", "name": "Proton VPN", "categories": ["COMMERCIAL_VPN"], "isNoLog": True,
                   "isAnonymous": True, "allowsCrypto": True, "metrics": {"distinctIPs": 60791, "churnRate": 0.0045}},
    "NEXUS_PROXY": {"tag": "NEXUS_PROXY", "name": "Nexus", "categories": ["RESIDENTIAL_PROXY"],
                    "isCallbackProxy": True, "metrics": {"distinctIPs": 147590}},
}


@pytest.fixture(autouse=True)
def _fresh_tag_cache():
    from stealthops.enrichment.providers import spur
    spur._TAG_CACHE.clear()
    yield
    spur._TAG_CACHE.clear()


def _responder(m, url, kw):  # noqa: ANN001
    if "/v2/context/" in url:
        resp = make_response(url, 200, CONTEXT)
        resp.headers["x-result-dt"] = "20261222"
        return resp
    if "/v2/metadata/tags/" in url:
        tag = url.rsplit("/", 1)[-1]
        return make_response(url, 200, TAGS[tag]) if tag in TAGS else make_response(url, 404, {"code": 404})
    if url.endswith("/status"):
        return make_response(url, 200, {"active": True, "queriesRemaining": 1234, "serviceTier": "online"})
    return make_response(url, 404)


def _run(netjail):  # noqa: ANN001
    from stealthops.enrichment.providers import spur
    netjail.responder = _responder
    return spur.run(IP, "k")


class TestAdapter:
    def test_new_fields(self, netjail) -> None:  # noqa: ANN001
        out = _run(netjail)
        assert out["services"] == ["OPENVPN", "IPSEC"]
        assert out["tunnel_entries"] == [ENTRY] and out["tunnels"][0]["entries"] == [ENTRY]
        assert out["client_countries"] == 3 and out["client_spread"] == 4724209
        assert out["client_concentration"]["city"] == "Fairless Hills"
        assert out["data_date"] == "2026-12-22" and out["anonymous"] is True

    def test_service_profiles_and_calls(self, netjail) -> None:  # noqa: ANN001
        out = _run(netjail)
        names = {p["tag"]: p for p in out["service_profiles"]}
        assert names["PROTON_VPN"]["seen_as"] == "tunnel operator" and names["PROTON_VPN"]["distinctIPs"] == 60791
        assert names["NEXUS_PROXY"]["seen_as"] == "proxy used by clients" and names["NEXUS_PROXY"]["isCallbackProxy"]
        assert out["calls_made"] == 3
        again = _run(netjail)                     # tags kept in memory: only the context query
        assert again["calls_made"] == 1 and len(again["service_profiles"]) == 2

    def test_unknown_tag_is_quiet(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import spur
        netjail.responder = _responder
        profile, error, called = spur.tag_info("NO_SUCH_TAG", "k")
        assert profile is None and error == "unknown_tag" and called
        assert spur.tag_info("bad tag!", "k")[1] == "invalid_tag"

    def test_tags_off(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import spur
        netjail.responder = _responder
        out = spur.run(IP, "k", tags=False)
        assert "service_profiles" not in out and out["calls_made"] == 1

    def test_status(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import spur
        netjail.responder = _responder
        assert spur.status("k") == {"active": True, "queries_remaining": 1234, "tier": "online"}


class TestOutputs:
    def test_flags(self, netjail) -> None:  # noqa: ANN001
        from stealthops import flags
        texts = [f["text"] for f in flags.provider_flags("spur", _run(netjail))]
        assert "anonymous VPN exit (Proton VPN): entered from 1 IP" in texts
        assert "proxy networks seen on this IP: Nexus" in texts
        assert any(t.startswith("Spur risk tags") for t in texts)

    def test_view(self, netjail) -> None:  # noqa: ANN001
        from stealthops import views
        items = views.build("spur", _run(netjail), target=IP)
        labels = {i.get("label") for i in items}
        assert {"Entry IPs of Proton VPN", "Service profiles (Spur)", "Services (protocols)", "Data date"} <= labels
        assert items[0]["text"].startswith("anonymous VPN exit (Proton VPN)")
        assert "proxy networks seen on it: Nexus" in items[0]["text"]

    def test_entry_entities(self, netjail) -> None:  # noqa: ANN001
        from stealthops import entities
        ents = entities.extract("spur", _run(netjail), exclude=[IP])
        entry = [e for e in ents if e["value"] == ENTRY]
        assert entry and entry[0]["noise"] == "anonymizer_infrastructure"
        assert "Proton" in entry[0]["relation"] or "PROTON" in entry[0]["relation"]

    def test_bulk_column(self, netjail) -> None:  # noqa: ANN001
        from stealthops import bulk
        row = bulk.flatten_result(IP, {"enrichment": {"providers": {"spur": _run(netjail)}}})
        assert row["Spur"].startswith("anonymous VPN exit (Proton VPN)") and "proxy networks: Nexus" in row["Spur"]
        assert "spur" in bulk.TRIAGE_PRESET_PROVIDERS


class TestServiceAndConsole:
    def test_spur_tag_tool_cached(self, svc_keyed, netjail) -> None:  # noqa: ANN001
        netjail.responder = _responder
        out = svc_keyed.spur_tag("proton_vpn")
        assert not out.get("error")
        assert out["results"]["spur"]["data"]["name"] == "Proton VPN"
        netjail.calls.clear()
        from stealthops.enrichment.providers import spur
        spur._TAG_CACHE.clear()
        again = svc_keyed.spur_tag("PROTON_VPN")
        assert again["results"]["spur"]["cached_at"] and not netjail.calls

    def test_spur_tag_unknown_and_invalid(self, svc_keyed, netjail) -> None:  # noqa: ANN001
        netjail.responder = _responder
        assert svc_keyed.spur_tag("NO_SUCH_TAG")["error"] == "unknown_tag"
        assert svc_keyed.spur_tag("bad tag!")["error"]

    def test_accounts_line(self, svc_keyed, netjail) -> None:  # noqa: ANN001
        from stealthops.console_parse import spur_account_line
        netjail.responder = _responder
        accounts = svc_keyed.spur_accounts()
        assert accounts[0]["queries_remaining"] == 1234
        assert spur_account_line(accounts) == "  Spur: key 0: 1,234 queries left, tier online"
        listed = svc_keyed.list_providers()
        assert "queries_remaining" in str(listed)

    def test_console_parse(self) -> None:
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(["spur", "tag", "PROTON_VPN"]) == ("spur_tag", {"tag": "PROTON_VPN"})
        assert parse_pivot_command(["sr", "tag", "X"]) == ("spur_tag", {"tag": "X"})
        assert isinstance(parse_pivot_command(["spur", "tag"]), str)


class TestTunnelRoles:
    """Shapes seen live 2026-12-23 (values here are synthetic)."""

    def _texts(self, payload: dict) -> list[str]:
        from stealthops import flags
        return [f["text"] for f in flags.provider_flags("spur", payload)]

    def test_entry_server_lists_exits(self) -> None:
        from stealthops import entities, views
        p = {"ip": IP, "tunnels": [{"type": "VPN", "operator": "MULLVAD_VPN", "anonymous": True,
                                    "exits": ["198.51.100.9", "198.51.100.10"]}], "data_date": "2026-12-23"}
        assert self._texts(p) == ["anonymous VPN entry server (Mullvad VPN): traffic leaves at 2 other IPs"]
        items = views.build("spur", p, target=IP)
        assert any(i.get("label") == "Exit IPs of Mullvad VPN" for i in items)
        ents = entities.extract("spur", p, exclude=[IP])
        assert {e["value"] for e in ents} == {"198.51.100.9", "198.51.100.10"}
        assert all("exit of Mullvad VPN" in e["relation"] for e in ents)

    def test_tor_relay_or_exit(self) -> None:
        p = {"ip": IP, "tunnels": [{"type": "PROXY", "operator": "TOR_PROXY", "anonymous": True}]}
        assert self._texts(p) == ["Tor node (relay or exit: Spur doesn't say which)"]

    def test_non_anonymous_vpn_without_operator(self) -> None:
        from stealthops import flags, views
        p = {"ip": IP, "services": ["OPENVPN"], "tunnels": [{"type": "VPN", "anonymous": False}]}
        fl = flags.provider_flags("spur", p)
        assert [f["text"] for f in fl] == ["VPN server, not an anonymity service (no VPN provider named)"]
        assert fl[0]["tone"] is None
        assert views.build("spur", p)[0]["text"].startswith("VPN server, not an anonymity service")

    def test_operator_without_ip_lists(self) -> None:
        p = {"ip": IP, "tunnels": [{"type": "VPN", "operator": "NORD_VPN", "anonymous": True}]}
        assert self._texts(p) == ["anonymous VPN server (Nord VPN)"]
        p = {"ip": IP, "tunnels": [{"type": "PROXY", "operator": "EXAMPLE_PROXY", "anonymous": True}]}
        assert self._texts(p) == ["anonymous proxy (Example Proxy)"]

    def test_nothing_seen(self) -> None:
        from stealthops import bulk, views
        p = {"ip": IP, "infrastructure": "DATACENTER"}
        assert views.build("spur", p)[0]["text"] == "No VPN, proxy or Tor seen; datacenter"
        row = bulk.flatten_result(IP, {"enrichment": {"providers": {"spur": p}}})
        assert row["Spur"] == "no VPN, proxy or Tor seen; datacenter"
