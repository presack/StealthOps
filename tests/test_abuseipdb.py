"""AbuseIPDB adapter: report comments, category counts, comment-pattern grouping."""

from __future__ import annotations

import pytest

from conftest import make_response
from helpers import TARGET_IP
from stealthops import entities as ent, noise
from stealthops.enrichment.providers.abuseipdb import _digest_reports, comment_pattern


ABUSE_BODY = {"data": {
    "ipAddress": TARGET_IP, "abuseConfidenceScore": 100, "totalReports": 4, "numDistinctUsers": 3,
    "hostnames": ["scanner.bad.example"], "isTor": False,
    "reports": [
        {"reportedAt": "2026-11-01T00:00:00+00:00", "categories": [18, 22], "reporterCountryCode": "DE",
         "comment": "SSH brute force, user root"},
        {"reportedAt": "2026-12-01T00:00:00+00:00", "categories": [21], "reporterCountryCode": "US",
         "comment": "GET /wp-login.php payload from hxxp://drop[.]bad.example/x.sh  149.112.112.11"},
        {"reportedAt": "2026-11-15T00:00:00+00:00", "categories": [18, 22], "reporterCountryCode": "DE",
         "comment": "SSH brute force, user root"},
        {"reportedAt": "2026-10-01T00:00:00+00:00", "categories": [14], "reporterCountryCode": "FR", "comment": ""},
    ]}}


class TestAbuseIPDB:
    def test_reports_digested(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import abuseipdb
        netjail.responder = lambda m, url, kw: make_response(url, 200, ABUSE_BODY)
        out = abuseipdb.run(TARGET_IP, "k")
        assert out["reports_returned"] == 4 and out["reports"][0]["reported_at"].startswith("2026-12-01")
        assert out["category_counts"] == {"Brute-Force": 2, "SSH": 2, "Port Scan": 1, "Web App Attack": 1}
        assert out["distinct_reporters"] == 3 and out["hostnames"] == ["scanner.bad.example"]
        ssh = next(c for c in out["report_comments"] if c["comment"].startswith("SSH"))
        assert ssh["times_reported"] == 2 and ssh["first_reported_at"].startswith("2026-11-01")
        assert len(out["report_comments"]) == 2  # empty comment skipped, duplicate merged
        assert "top=" in abuseipdb.summary(out)

    def test_comment_indicators_become_entities(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import abuseipdb
        netjail.responder = lambda m, url, kw: make_response(url, 200, ABUSE_BODY)
        found = ent.extract("abuseipdb", abuseipdb.run(TARGET_IP, "k"), exclude=[TARGET_IP])
        values = {(e["type"], e["value"]) for e in found}
        assert ("url", "http://drop.bad.example/x.sh") in values
        assert ("ip", "149.112.112.11") in values
        assert ("domain", "scanner.bad.example") in values

    def test_console_shows_comments(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import abuseipdb
        from stealthops.formatter import format_enrichment_report
        netjail.responder = lambda m, url, kw: make_response(url, 200, ABUSE_BODY)
        payload = abuseipdb.run(TARGET_IP, "k")
        text = format_enrichment_report({"target": TARGET_IP, "providers": {"abuseipdb": payload}})
        assert "SSH brute force" in text and "Brute-Force x2" in text

    def test_bulk_column(self) -> None:
        from stealthops.bulk import TRIAGE_COLUMNS, flatten_result
        assert "AbuseIPDB Categories" in TRIAGE_COLUMNS
        row = flatten_result(TARGET_IP, {"enrichment": {"providers": {"abuseipdb": {
            "abuse_confidence_score": 90, "risk_level": "high", "category_counts": {"SSH": 3}}}}})
        assert row["AbuseIPDB Categories"] == "SSH x3"


class TestAbuseCommentGrouping:
    def test_comments_grouped_by_pattern(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import abuseipdb
        tool = "(https://github.com/sefinek/UFW-AbuseIPDB-Reporter)"
        reports = [{"reportedAt": f"2026-12-0{i}T00:00:00Z", "categories": [14],
                    "comment": f"Blocked by UFW [{port}/tcp] from {TARGET_IP}:{40000 + i} TTL={40 + i} {tool}"}
                   for i, port in enumerate((22, 80, 443, 8080), start=1)]
        reports.append({"reportedAt": "2026-11-01T00:00:00Z", "categories": [21], "comment": "GET /x.php from hxxp://drop.example/a.sh"})
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": {"abuseConfidenceScore": 50, "reports": reports}})
        out = abuseipdb.run(TARGET_IP, "k")
        top = out["report_comments"][0]
        assert top["times_reported"] == 4 and top["pattern"].startswith("Blocked by UFW [<n>/tcp] from <ip>")
        assert "<reporter-tool>" in top["pattern"]
        assert len(out["report_comments"]) == 2

    def test_reporter_tool_url_tagged_noise(self) -> None:
        found = ent.text_entities("see https://github.com/sefinek/UFW-AbuseIPDB-Reporter and http://drop.example/a.sh",
                                  "abuseipdb", "mentioned in abuse report comment")
        tags = {e["value"]: e.get("noise") for e in found if e["type"] == "url"}
        assert tags["https://github.com/sefinek/UFW-AbuseIPDB-Reporter"] == "reporter_tool"
        assert tags["http://drop.example/a.sh"] is None


class TestAbuseCommentPatterns:
    @pytest.mark.parametrize("text,expected", [
        ("2026-12-05 19:42:22 UTC Unauthorized activity to TCP port 9200.",
         "<time> Unauthorized activity to TCP port <n>."),
        ("[probe-smbits-44-56] 2026-12-05 21:53:42, Client: 192.0.2.139, x",
         "[probe-smbits-<n>-<n>] <time>, Client: <ip>, x"),
        ("2026-12-05T19:42:22.123Z SSH from 2001:db8::1", "<time> SSH from <ip>"),
        ("Dec 5 10:11:12 sshd fail from ::ffff:192.0.2.4", "Dec <n> <time> sshd fail from <ip>"),
        ("Reported by: github.com/sefinek/UFW-AbuseIPDB-Reporter", "Reported by: <reporter-tool>"),
        ("Reported by: https://github.com/sefinek/UFW-AbuseIPDB-Reporter", "Reported by: <reporter-tool>"),
        ("see github.com/someone/project", "see github.com/someone/project"),
    ])
    def test_patterns(self, text, expected) -> None:  # noqa: ANN001
        assert comment_pattern(text) == expected

    def test_ufw_host_variants_merge(self) -> None:
        reports = [{"reportedAt": f"2026-12-05T0{i}:00:00Z", "comment": f"Blocked by UFW on {host} [22/tcp] from 192.0.2.{i}:5{i}",
                    "categories": [18]} for i, host in enumerate(["hub", "edge-node02", "hub"])]
        out = _digest_reports(reports)
        assert len(out["report_comments"]) == 1
        top = out["report_comments"][0]
        assert top["pattern"] == "Blocked by UFW on <host> [<n>/tcp] from <ip>:<n>" and top["times_reported"] == 3
