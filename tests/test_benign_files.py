"""Benign / undetected files in malware pivots and placeholder pivot values (v1.1.68)."""
from __future__ import annotations

from stealthops.service import file_tools as ft

A, B, C, D, E = ("a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 64)


class TestTagBenign:
    def _merged(self):  # noqa: ANN202
        rows = [
            {"sha256": A, "source": "hybridanalysis", "verdict": "malicious", "detected": True,
             "first_seen": "2026-05-01T00:00:00", "family": "SomeRAT"},
            {"sha256": B, "source": "hybridanalysis", "verdict": "whitelisted", "detected": False,
             "whitelisted": True, "first_seen": "2026-05-02T00:00:00", "family": "jquery"},
            {"sha256": C, "source": "virustotal", "detected": False, "first_seen": "2019-01-01T00:00:00"},
            {"sha256": D, "source": "virustotal", "detected": False, "first_seen": "2026-04-01T00:00:00"},
            {"sha256": E, "source": "virustotal", "first_seen": "2026-04-01T00:00:00"},   # unassessed
            {"sha256": A, "source": "threatfox", "first_seen": "2026-05-03T00:00:00"},
        ]
        merged = ft.merge_samples(rows)
        ft.tag_benign(merged)
        return {m["sha256"]: m for m in merged}, merged

    def test_tags(self):
        by, merged = self._merged()
        assert "noise" not in by[A] and by[A]["detected"] is True
        assert by[B]["noise"] == "benign_common_file" and "whitelisted" in by[B]["noise_reason"]
        assert by[C]["noise"] == "benign_common_file" and "years before" in by[C]["noise_reason"]
        assert by[D]["noise"] == "no_detections"
        assert "noise" not in by[E]                                     # nobody assessed it: no claim
        noisy = [bool(m.get("noise")) for m in merged]
        assert noisy == sorted(noisy)                                   # noise sorted last

    def test_malware_only_source_counts_as_detected(self):
        merged = ft.merge_samples([{"sha256": A, "source": "malwarebazaar", "first_seen": "2026-01-01"}])
        ft.tag_benign(merged)
        assert merged[0]["detected"] is True and "noise" not in merged[0]


class TestPlaceholders:
    def test_is_placeholder(self):
        for value in ("Unknown", "none", "N/A", "0000000000000000", "-", "??", "", None, "not available"):
            assert ft.is_placeholder(value), value
        for value in ("Example Signing Ltd", "0a1b2c", "f34d5f2d4577ed6d9ceec516c1f5a744"):
            assert not ft.is_placeholder(value), value

    def test_pivot_queries_skip_placeholders(self):
        results = {"malwarebazaar": {"data": {
            "imphash": "00000000000000000000000000000000", "dhash_icon": "Unknown", "signature": "None",
            "code_sign": [{"subject_cn": "Unknown", "serial_number": "0"},
                          {"subject_cn": "Example Signing Ltd", "serial_number": "0a1b2c"}]}}}
        kinds = {(q["kind"], q["value"]) for q in ft.pivot_queries(results, A)}
        assert kinds == {("signer", "Example Signing Ltd"), ("serial", "0a1b2c")}


class TestAssessment:
    def test_unflagged_file_is_likely_benign(self):
        envs = {"virustotal": {"results": {"virustotal": {"data": {
                    "found": True, "last_analysis_stats": {"malicious": 0, "undetected": 60}}}}},
                "hybridanalysis": {"results": {"hybridanalysis": {"data": {
                    "found": True, "file": {"verdict": "whitelisted"}}}}}}
        out = ft.summarize(envs)
        assert out["assessment"].startswith("likely benign") and "whitelists" in out["assessment"]
        assert "flagged_by" not in out

    def test_flagged_file(self):
        envs = {"virustotal": {"results": {"virustotal": {"data": {
            "found": True, "last_analysis_stats": {"malicious": 30, "undetected": 30}}}}}}
        out = ft.summarize(envs)
        assert out["flagged_by"] == ["virustotal"] and "assessment" not in out
