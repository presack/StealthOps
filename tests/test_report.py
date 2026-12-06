"""PDF report: the same text as the console/CLI report, CONTEXT section included."""

from __future__ import annotations

import pytest

from helpers import TARGET_DOMAIN


def test_pdf_has_context(isolated_env, tmp_path, monkeypatch) -> None:  # noqa: ANN001
    pytest.importorskip("fpdf")
    from stealthops import report
    seen: list[str] = []
    real = report._safe
    monkeypatch.setattr(report, "_safe", lambda text: (seen.append(text), real(text))[1])
    result = {"dns": {"domain": TARGET_DOMAIN}, "address": {"query": TARGET_DOMAIN},
              "popularity": {"ranked": True, "rank": 120, "best_rank_30d": 100, "days_ranked_30d": 30,
                             "domain": TARGET_DOMAIN}}
    path = report.generate_report(TARGET_DOMAIN, result, out_path=str(tmp_path / "r.pdf"))
    assert path.exists() and path.stat().st_size > 1000
    body = seen[0]
    assert "=== CONTEXT ===" in body and "Tranco rank 120" in body
