"""stealthops.feeds: reference lists on disk, served at once, refreshed in the background."""
from __future__ import annotations

import json
import threading
import time

from conftest import make_response
from stealthops import feeds
from stealthops.enrichment.providers import abusech, spamhaus, torproject

EXITS = "# exit list\n203.0.113.44\n198.51.100.9\n"


def _register_test(name: str = "t_list", ttl: int = 3600) -> None:
    feeds.register(name, f"https://lists.example/{name}.txt", ttl, validate=lambda text: "203.0.113" in text)


def _http_calls(netjail, host: str = "lists.example") -> int:  # noqa: ANN001
    return sum(1 for c in netjail.calls if c.kind == "http" and c.host == host)


class TestFeedStore:
    def setup_method(self) -> None:
        self._registry = dict(feeds.REGISTRY)

    def teardown_method(self) -> None:
        feeds.REGISTRY.clear()
        feeds.REGISTRY.update(self._registry)

    def test_download_saved_and_reused_by_a_new_process(self, netjail):  # noqa: ANN001
        _register_test()
        netjail.responder = lambda m, url, kw: make_response(url, 200, EXITS, content_type="text/plain")
        text, fetched, error = feeds.get("t_list")
        assert error == "" and "203.0.113.44" in text and fetched > 0
        data, meta = feeds._paths("t_list")
        assert data.read_text(encoding="utf-8") == EXITS and json.loads(meta.read_text())["fetched_at"] == fetched
        feeds.reset()                                   # a new process: memory empty, disk kept
        netjail.responder = lambda m, url, kw: make_response(url, 500, "down", content_type="text/plain")
        text2, fetched2, error2 = feeds.get("t_list")
        assert text2 == EXITS and fetched2 == fetched and error2 == ""
        assert _http_calls(netjail) == 1

    def test_stale_copy_served_while_refresh_runs(self, netjail):  # noqa: ANN001
        _register_test(ttl=60)
        feeds._mem["t_list"] = ("old 203.0.113.1\n", time.time() - 3600)
        gate = threading.Event()

        def slow(m, url, kw):  # noqa: ANN001, ANN202
            gate.wait(5)
            return make_response(url, 200, EXITS, content_type="text/plain")
        netjail.responder = slow
        text, _, error = feeds.get("t_list")
        assert text == "old 203.0.113.1\n" and error == ""          # no wait for the refresh
        gate.set()
        for _ in range(1500):
            if feeds._mem["t_list"][0] == EXITS:
                break
            time.sleep(0.02)
        assert feeds._mem["t_list"][0] == EXITS

    def test_concurrent_first_calls_download_once(self, netjail):  # noqa: ANN001
        _register_test()
        gate = threading.Event()

        def slow(m, url, kw):  # noqa: ANN001, ANN202
            gate.wait(5)
            return make_response(url, 200, EXITS, content_type="text/plain")
        netjail.responder = slow
        results = []
        threads = [threading.Thread(target=lambda: results.append(feeds.get("t_list"))) for _ in range(4)]
        for t in threads:
            t.start()
        time.sleep(0.2)
        gate.set()
        for t in threads:
            t.join(5)
        assert [r[0] for r in results] == [EXITS] * 4
        assert _http_calls(netjail) == 1

    def test_failure_is_remembered_and_old_copy_kept(self, netjail):  # noqa: ANN001
        _register_test(ttl=60)
        netjail.responder = lambda m, url, kw: make_response(url, 503, "<html>busy</html>", content_type="text/html")
        text, _, error = feeds.get("t_list")
        assert text is None and error == "HTTP 503"
        assert feeds.get("t_list")[2] == "HTTP 503" and _http_calls(netjail) == 1   # no retry storm
        # a list that does not validate is refused, never stored
        feeds.reset()
        netjail.responder = lambda m, url, kw: make_response(url, 200, "unexpected", content_type="text/plain")
        assert feeds.get("t_list")[2] == "empty or unexpected list"
        assert not feeds._paths("t_list")[0].exists()

    def test_status(self, netjail):  # noqa: ANN001
        _register_test()
        netjail.responder = lambda m, url, kw: make_response(url, 200, EXITS, content_type="text/plain")
        feeds.get("t_list")
        row = feeds.status()["t_list"]
        assert row["fetched_at"] and row["stale"] is False and row["error"] is None


class TestWarmUp:
    def test_off_switch(self, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_FEEDS_WARMUP", "off")
        assert feeds.warm_up() is None

    def test_warm_up_downloads_every_list_once(self, netjail, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_FEEDS_WARMUP", "on")
        from stealthops import cloud_ranges
        monkeypatch.setattr(cloud_ranges, "ensure_loading", lambda: None)
        netjail.responder = lambda m, url, kw: make_response(url, 503, "", content_type="text/plain")
        thread = feeds.warm_up()
        assert thread is not None and feeds.warm_up() is thread      # once per process
        thread.join(10)
        urls = {c.url.split("?")[0] for c in netjail.calls if c.kind == "http"}
        assert {"https://check.torproject.org/torbulkexitlist", "https://onionoo.torproject.org/summary",
                abusech.FEODO, abusech.SSLBL, *spamhaus.FEEDS.values()} <= urls


class TestProvidersUseStore:
    def test_tor_exit_list_from_disk_without_network(self, netjail):  # noqa: ANN001
        netjail.responder = lambda m, url, kw: (make_response(url, 200, EXITS, content_type="text/plain")
                                                if "torbulkexitlist" in url else
                                                make_response(url, 200, {"relays": []}))
        assert "203.0.113.44" in torproject._exits()[0]
        feeds.reset()
        torproject._feeds.clear()
        before = len(netjail.calls)
        assert "203.0.113.44" in torproject._exits()[0]
        assert len(netjail.calls) == before

    def test_sslbl_parsed_once_per_download(self, netjail):  # noqa: ANN001
        sha = "a" * 40
        body = f"# SSLBL\n2026-01-01 00:00:00,{sha},ExampleBot C&C\n"
        netjail.responder = lambda m, url, kw: make_response(url, 200, body, content_type="text/plain")
        table, error = abusech._sslbl_table()
        assert error == "" and table[sha]["reason"] == "ExampleBot C&C"
        assert abusech._sslbl_table()[0] is table
