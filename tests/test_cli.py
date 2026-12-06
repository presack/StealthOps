"""CLI single-shot: result cache, --no-cache, JSON output."""

from __future__ import annotations

import argparse
import json

import pytest

from conftest import make_response
from helpers import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP
from stealthops import budget, cache, runner
from stealthops.enrichment.manager import EnrichmentManager


@pytest.fixture
def keyed(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()


class FakeEngine:
    def __init__(self, passive: bool = False) -> None:
        self.config = argparse.Namespace(passive_only=passive)
        self.calls = 0

    def run_all(self, target: str, include_headers: bool = False) -> dict:
        self.calls += 1
        return {"target": target, "dns": {"A": ["192.0.2.10"]}}


def _vt_ok(netjail):  # noqa: ANN001
    netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": {"attributes": {"last_analysis_stats": {}}}})


class TestCliCache:
    def test_core_and_enrichment_from_cache(self, netjail, keyed, monkeypatch, capsys) -> None:  # noqa: ANN001
        monkeypatch.setattr(runner, "internet_available", lambda timeout=1.0: True)
        _vt_ok(netjail)
        engine, manager = FakeEngine(), EnrichmentManager()
        rc, first = runner.execute_query(engine, TARGET_IP, True, enrichment_manager=manager,
                                         enrichment_selection="virustotal", use_cache=True)
        assert rc == 0 and engine.calls == 1 and len(netjail.calls) == 1
        out = capsys.readouterr()
        assert json.loads(out.out)["target"] == TARGET_IP and "cached" not in out.err
        rc, second = runner.execute_query(engine, TARGET_IP, True, enrichment_manager=manager,
                                          enrichment_selection="virustotal", use_cache=True)
        out = capsys.readouterr()
        assert engine.calls == 1 and len(netjail.calls) == 1
        assert "core cached" in out.err and "1 provider(s) from cache" in out.err
        assert "_cached_at" not in json.dumps(second)  # moved into the stderr note
        runner.execute_query(engine, TARGET_IP, True, enrichment_manager=manager,
                             enrichment_selection="virustotal", use_cache=True, fresh=True)
        assert engine.calls == 2 and len(netjail.calls) == 2

    def test_headers_and_passive_bypass_or_separate(self, keyed, monkeypatch, capsys) -> None:  # noqa: ANN001
        monkeypatch.setattr(runner, "internet_available", lambda timeout=1.0: True)
        engine = FakeEngine()
        runner.execute_query(engine, TARGET_DOMAIN, True, use_cache=True)
        runner.execute_query(engine, TARGET_DOMAIN, True, use_cache=True, include_headers=True)
        assert engine.calls == 2  # a headers run always goes live
        passive = FakeEngine(passive=True)
        runner.execute_query(passive, TARGET_DOMAIN, True, use_cache=True)
        assert passive.calls == 1  # the full cached result never stands in for a passive one
        assert cache.get(TARGET_DOMAIN, "core-passive") and cache.get(TARGET_DOMAIN, "core")


def test_redirected_output_is_utf8(monkeypatch) -> None:  # noqa: ANN001
    """`stealthops --providers | more` on Windows: cp1252 can't encode the table's box characters."""
    import io
    import sys

    from stealthops import cli
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(io.BytesIO(), encoding="cp1252"))
    cli._utf8_when_redirected()
    assert sys.stdout.encoding == "utf-8"
    print("──")  # would raise UnicodeEncodeError under cp1252


def test_block_flag_is_tristate() -> None:
    import sys

    from stealthops import cli
    for argv, expected in ((["x"], None), (["x", "--block-non-tor"], True), (["x", "--no-block-non-tor"], False)):
        old = sys.argv
        sys.argv = ["stealthops", *argv]
        try:
            _, args = cli.parse_args()
        finally:
            sys.argv = old
        assert args.block_non_tor is expected
