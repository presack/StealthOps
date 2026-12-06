"""baseline_check: background rate of a name on random IPs."""

from __future__ import annotations


class TestBaseline:
    def _stub(self, svc_keyed, monkeypatch, names_by_ip):  # noqa: ANN001
        from stealthops.enrichment.providers import dnsdb
        ips = list(names_by_ip)
        monkeypatch.setattr(svc_keyed, "_sample_ips", lambda asn, count, rng: (ips[:count], None))
        monkeypatch.setattr(dnsdb, "ip_names", lambda ip, key, limit=200, since=None: {
            "source": "dnsdb", "ip": ip, "names": names_by_ip[ip]})

    def test_background_noise(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        names = {f"198.51.100.{i}": ([f"r{i}.wild.example"] if i % 4 == 0 else [f"h{i}.other.example"])
                 for i in range(20)}
        self._stub(svc_keyed, monkeypatch, names)
        out = svc_keyed.baseline_check("*.wild.example", asn="AS64500", n=20, observed="12/150")
        b = out["baseline"]
        assert b["matching_ips"] == 5 and b["background_rate"] == 0.25 and b["scope"] == "AS64500"
        assert b["verdict"] == "consistent_with_background" and any("known_noise" in w for w in out["warnings"])

    def test_above_background(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        self._stub(svc_keyed, monkeypatch, {f"198.51.100.{i}": [f"h{i}.other.example"] for i in range(20)})
        b = svc_keyed.baseline_check("panel.example", asn="64500", observed="30/100")["baseline"]
        assert b["matching_ips"] == 0 and b["verdict"] == "above_background"

    def test_validation(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        assert svc_keyed.baseline_check("bad pattern!")["error"]
        assert "asn" in svc_keyed.baseline_check("x.example", asn="cloudflare")["error"]
        assert "observed" in svc_keyed.baseline_check("x.example", asn="1", observed="lots")["error"]
        assert netjail.calls == []


class TestBaselineQueryCap:
    def test_query_count_cap_and_both_rates(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import dnsdb
        names = {f"198.51.100.{i}": ([f"r{i}.wild.example"] if i < 4 else [] if i < 12 else ["h.other.example"])
                 for i in range(20)}
        pool = list(names)

        def sample(asn, count, rng):  # noqa: ANN001
            batch = pool[:count]
            del pool[:count]
            return batch, None
        monkeypatch.setattr(svc_keyed, "_sample_ips", sample)
        monkeypatch.setattr(dnsdb, "ip_names", lambda ip, key, limit=200, since=None: {
            "source": "dnsdb", "ip": ip, "names": names[ip]})
        b = svc_keyed.baseline_check("*.wild.example", asn="64500", n=10, max_queries=20, observed="2/20")["baseline"]
        assert b["dnsdb_queries"] == 20 and b["max_queries"] == 20
        assert b["background_rate_all_ips"] == 0.2 and b["background_rate_ips_with_dns_data"] == 0.3333
        assert b["observed_basis"] == "all_ips" and b["background_rate"] == 0.2
        assert svc_keyed.baseline_check("x.example", asn="1", observed_basis="weird")["error"]
