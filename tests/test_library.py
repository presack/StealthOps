"""Library use of StealthService (scripts importing it in-process): full Shodan page assets, key
sources and plan-aware key order, account-derived search budget, unshrunk results, bulk urlscan
reading, one cache file for every entry point, the supported import path."""

from __future__ import annotations

import json
import os
import sqlite3
from urllib.parse import parse_qs, urlparse

import pytest

from conftest import FakeTor, make_response
from helpers import TARGET_DOMAIN, TARGET_IP, assert_no_secrets
from stealthops import budget, cache
from stealthops.enrichment.providers import shodan
from stealthops.service import StealthService

PAID = "FAKEPAIDshodankey0123456789ab"
DEV = "FAKEDEVshodankey0123456789abc"
STAMP = "1767225600"
PAGE = (f'<html><head><title>Panel</title><script type="module" crossorigin src="/assets/index-Ab12Cd34.js?v={STAMP}">'
        f'</script><link rel="stylesheet" href="/assets/index-Ef56Gh78.css?v={STAMP}">'
        '<link rel="icon" href="data:image/png;base64,AAAA"></head><body></body></html>')


def _match(ip: str = TARGET_IP, ts: str = "2026-11-01T00:00:00.000000", html: str = PAGE) -> dict:
    return {"ip_str": ip, "port": 443, "transport": "tcp", "timestamp": ts, "hostnames": [], "domains": [],
            "http": {"title": "Panel", "status": 200, "html": html, "html_hash": 111, "title_hash": 222}}


def _shodan_responder(search_status: dict[str, int] | None = None, matches: list | None = None):  # noqa: ANN001
    plans = {PAID: {"plan": "stream-100", "query_credits": 100000}, DEV: {"plan": "dev", "query_credits": 100}}

    def responder(m, url, kw):  # noqa: ANN001
        key = (kw.get("params") or {}).get("key") or parse_qs(urlparse(url).query).get("key", [""])[0]
        if "/api-info" in url:
            return make_response(url, 200, plans.get(key, {"plan": "oss", "query_credits": 0}))
        if "/shodan/host/count" in url:
            return make_response(url, 200, {"total": len(matches if matches is not None else [_match()])})
        if "/shodan/host/search" in url:
            status = (search_status or {}).get(key, 200)
            if status != 200:
                return make_response(url, status, {"error": "Access denied"})
            return make_response(url, 200, {"total": 1, "matches": matches if matches is not None else [_match()]})
        return make_response(url, 404, {})
    return responder


@pytest.fixture
def keys_file(isolated_env, monkeypatch, tmp_path):  # noqa: ANN001
    def write(**values: str) -> None:
        folder = tmp_path / "keys"
        folder.mkdir(exist_ok=True)
        (folder / "keys.env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    budget._reset_for_tests()
    return write


def _svc(**kw) -> StealthService:  # noqa: ANN003
    return StealthService(tor_engine=FakeTor(up=True), **kw)


class TestShodanHtml:
    def test_banner_assets(self) -> None:
        b = shodan.banner(_match())
        assert b["html_assets"] == [f"/assets/index-Ab12Cd34.js?v={STAMP}", f"/assets/index-Ef56Gh78.css?v={STAMP}"]
        assert b["html"] == PAGE
        many = "".join(f'<script src="/s{i}.js"></script>' for i in range(80))
        assert len(shodan.banner(_match(html=many))["html_assets"]) == shodan.HTML_ASSET_CAP
        big = shodan.banner(_match(html="x" * (shodan.HTML_KEEP_BYTES + 10)))
        assert len(big["html"]) == shodan.HTML_KEEP_BYTES and big["html_truncated"]

    def test_search_assets_by_default_html_on_request_one_credit(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(SHODAN_API_KEY=PAID)
        netjail.responder = _shodan_responder()
        svc = _svc()
        out = svc.shodan_search("http.title_hash:222")
        m = out["results"]["shodan"]["data"]["matches"][0]
        assert m["html_assets"][0].endswith(f"?v={STAMP}") and "html" not in m
        again = svc.shodan_search("http.title_hash:222", include_html=True)  # same page from cache: no credit
        assert again["results"]["shodan"]["data"]["matches"][0]["html"] == PAGE
        assert sum("/host/search" in c.url for c in netjail.calls) == 1
        # Shodan's search minifies banners (drops http.html) unless told not to
        assert "minify=false" in next(c.url for c in netjail.calls if "/host/search" in c.url)
        assert budget.usage("shodan_search")["month"] == 1

    def test_history_span_per_install(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(SHODAN_API_KEY=PAID)
        later = PAGE.replace(STAMP, "1769904000")
        data = [_match(ts="2026-10-01T00:00:00.000000"), _match(ts="2026-10-05T00:00:00.000000"),
                _match(ts="2026-11-01T00:00:00.000000", html=later)]
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": data})
        svc = _svc()
        spans = svc.shodan_history(TARGET_IP)["results"]["shodan"]["data"]["ports"]["443/tcp"]
        assert [s["html_assets"][0].rsplit("=", 1)[1] for s in spans] == [STAMP, "1769904000"]
        assert spans[0]["observations"] == 2 and "html" not in spans[0]
        assert (spans[0]["port"], spans[0]["transport"]) == (443, "tcp")  # same fields as search matches
        full = svc.shodan_history(TARGET_IP, include_html=True)["results"]["shodan"]["data"]["ports"]["443/tcp"]
        assert full[1]["html"] == later


class TestShodanKeys:
    def test_list_providers_sources_and_plans(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(SHODAN_API_KEY=f"{PAID},{DEV}")
        netjail.responder = _shodan_responder()
        out = _svc().list_providers()
        sh = out["results"]["providers"]["shodan"]
        assert sh["keys_configured"] == 2 and sh["key_source"] == "keys.env"
        assert [(a["index"], a["plan"], a["query_credits"]) for a in sh["accounts"]] == [
            (0, "stream-100", 100000), (1, "dev", 100)]
        text = json.dumps(out)
        assert PAID not in text and DEV not in text
        before = len(netjail.calls)
        _svc().list_providers()  # plans cached for an hour
        assert len(netjail.calls) == before

    def test_paid_key_first_and_reported(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(SHODAN_API_KEY=f"{DEV},{PAID}")  # dev listed first
        netjail.responder = _shodan_responder()
        out = _svc().shodan_search("http.title_hash:222")
        searches = [c.url for c in netjail.calls if "/host/search" in c.url]
        assert len(searches) == 1 and PAID in searches[0]
        assert out["quota"]["shodan_account"] == {"plan": "stream-100", "query_credits_left": 100000, "key_index": 1}
        assert_no_secrets(json.dumps(out)) and PAID not in json.dumps(out)

    def test_403_moves_to_next_key(self, netjail, keys_file, monkeypatch) -> None:  # noqa: ANN001
        keys_file(SHODAN_API_KEY=f"{PAID},{DEV}")
        netjail.responder = _shodan_responder(search_status={PAID: 403})
        out = _svc().shodan_search("http.title_hash:222")
        searches = [c.url for c in netjail.calls if "/host/search" in c.url]
        assert [PAID in searches[0], DEV in searches[1]] == [True, True]
        assert out["results"]["shodan"]["ok"] and out["quota"]["shodan_account"]["plan"] == "dev"

    def test_user_environment_changed_since_start(self, netjail, keys_file, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import service
        store = {"SHODAN_API_KEY": DEV}
        monkeypatch.setattr(service, "_read_user_env", lambda names: dict(store))
        monkeypatch.setenv("SHODAN_API_KEY", DEV)
        svc = _svc()
        assert svc._key_source("shodan")["key_source"] == "process environment"
        store["SHODAN_API_KEY"] = f"{PAID},{DEV}"  # user adds the paid key while the server runs
        svc._refresh_keys()
        assert svc.manager._keys["shodan"] == [PAID, DEV]
        assert svc._key_source("shodan") == {"keys_configured": 2,
                                             "key_source": "user environment (newer than this process's copy)"}
        keys_file(SHODAN_API_KEY=DEV)  # keys.env wins over the user environment
        svc._refresh_keys()
        assert svc.manager._keys["shodan"] == [DEV] and svc._key_source("shodan")["key_source"] == "keys.env"

    def test_unchanged_user_environment_never_overrides_process(self, keys_file, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import service
        monkeypatch.setattr(service, "_read_user_env", lambda names: {"SHODAN_API_KEY": DEV})
        monkeypatch.setenv("SHODAN_API_KEY", PAID)  # a script's own choice
        svc = _svc()
        svc._refresh_keys()
        assert svc.manager._keys["shodan"] == [PAID]


    def test_inherited_subset_takes_user_variable(self, keys_file, monkeypatch) -> None:  # noqa: ANN001
        """A shell opened before the second key was added: the inherited list is a strict subset."""
        from stealthops import service
        monkeypatch.setattr(service, "_read_user_env", lambda names: {"SHODAN_API_KEY": f"{DEV},{PAID}"})
        monkeypatch.setenv("SHODAN_API_KEY", DEV)
        svc = _svc()
        svc._refresh_keys()
        assert svc.manager._keys["shodan"] == [DEV, PAID]
        assert svc._key_source("shodan")["key_source"] == "user environment (newer than this process's copy)"

    def test_user_environment_used_when_process_has_none(self, keys_file, monkeypatch) -> None:  # noqa: ANN001
        """A server launched from a session older than the key: the user variable is the only copy."""
        from stealthops import service
        monkeypatch.setattr(service, "_read_user_env", lambda names: {"SHODAN_API_KEY": DEV})
        monkeypatch.delenv("SHODAN_API_KEY", raising=False)
        svc = _svc()
        svc._refresh_keys()
        assert svc.manager._keys["shodan"] == [DEV]
        assert svc._key_source("shodan")["key_source"] == "user environment (not inherited by this process)"


class TestShodanBudget:
    def test_budget_follows_account(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(SHODAN_API_KEY=PAID)
        netjail.responder = _shodan_responder()
        budget.record("shodan_search", 150)  # past the old dev-plan default of 100
        out = _svc().shodan_search("http.title_hash:222")
        assert not out.get("error")
        q = out["quota"]["shodan_search"]
        assert q["used"]["month"] == 151 and q["remaining"]["month"] == 100000  # Shodan's own count
        assert q["limits_source"] == "provider account"

    def test_variable_wins_and_is_named(self, netjail, keys_file, monkeypatch) -> None:  # noqa: ANN001
        keys_file(SHODAN_API_KEY=PAID)
        monkeypatch.setenv("STEALTHOPS_BUDGET_SHODAN_SEARCH", "month=1")
        netjail.responder = _shodan_responder()
        budget.record("shodan_search")
        out = _svc().shodan_search("http.title_hash:222")
        assert out["error"] == "budget_exhausted"
        assert any("STEALTHOPS_BUDGET_SHODAN_SEARCH=month=" in w for w in out["warnings"])

    def test_free_calls_never_count_as_searches(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(SHODAN_API_KEY=PAID)
        netjail.responder = _shodan_responder(matches=[])
        svc = _svc()
        out = svc.shodan_search("http.title_hash:222")
        assert any("no credit spent" in w for w in out["warnings"])
        svc.shodan_search("http.title_hash:222", count_only=True)
        svc.list_providers()
        assert budget.usage("shodan_search").get("month", 0) == 0


def _scans(n: int) -> dict:
    rows = [{"_id": f"uuid-{i}", "sort": [1700000000000 - i, f"uuid-{i}"],
             "task": {"time": f"2026-11-{1 + i % 28:02d}T00:00:00Z", "url": f"https://s{i}.{TARGET_DOMAIN}/"},
             "page": {"url": f"https://s{i}.{TARGET_DOMAIN}/" + "p" * 900, "domain": f"s{i}.{TARGET_DOMAIN}",
                      "ip": TARGET_IP, "title": "T" * 200}} for i in range(n)]
    return {"total": n, "has_more": False, "results": rows}


class TestUnshrunk:
    def test_library_mode_returns_every_row(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(URLSCAN_API_KEY="FAKEURLSCANkey0123456789abcd")
        netjail.responder = lambda m, url, kw: make_response(url, 200, _scans(38))
        out = _svc(max_result_bytes=None).urlscan_search(f"domain:{TARGET_DOMAIN}", limit=100)
        assert len(out["results"]["urlscan"]["data"]["scans"]) == 38 and not out["truncated"]

    def test_mcp_mode_cuts_whole_rows_with_a_cursor(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(URLSCAN_API_KEY="FAKEURLSCANkey0123456789abcd")
        netjail.responder = lambda m, url, kw: make_response(url, 200, _scans(38))
        out = _svc().urlscan_search(f"domain:{TARGET_DOMAIN}", limit=100)
        scans = out["results"]["urlscan"]["data"]["scans"]
        assert 1 <= len(scans) < 38
        assert out["next_cursor"] == scans[-1]["sort"] == f"{1700000000000 - (len(scans) - 1)},uuid-{len(scans) - 1}"
        assert any("nothing is lost" in w for w in out["warnings"])
        # the cursor reaches the rest
        rest = _scans(38)
        rest["results"] = rest["results"][len(scans):]
        netjail.responder = lambda m, url, kw: make_response(url, 200, rest)
        nxt = _svc().urlscan_search(f"domain:{TARGET_DOMAIN}", limit=100, cursor=out["next_cursor"])
        assert "search_after" in netjail.calls[-1].url
        assert nxt["results"]["urlscan"]["data"]["scans"][0]["uuid"] == f"uuid-{len(scans)}"


UUID = "01a23493-69dc-7349-8ef7-67d05ebf7081"


def _result_json(n: int) -> dict:
    hashes = [f"{i:064x}" for i in range(n)]
    reqs = [{"request": {"type": "Document" if i == 0 else "Script",
                         "request": {"url": f"https://{TARGET_DOMAIN}/r{i}.js"}},
             "response": {"hash": h, "size": 10, "response": {"status": 200}}} for i, h in enumerate(hashes)]
    return {"task": {"time": "2026-12-01T10:00:00Z", "url": f"https://{TARGET_DOMAIN}/"},
            "page": {"url": f"https://{TARGET_DOMAIN}/", "domain": TARGET_DOMAIN},
            "lists": {"hashes": hashes, "domains": [TARGET_DOMAIN]}, "data": {"requests": reqs}}


class TestUrlscanResultBulk:
    def test_one_call_all_hashes(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(URLSCAN_API_KEY="FAKEURLSCANkey0123456789abcd")
        netjail.responder = lambda m, url, kw: make_response(url, 200, _result_json(60))
        out = _svc().urlscan_result(UUID, body=False, dom=False, scripts=False, requests_limit=100)
        assert len(netjail.calls) == 1 and "/api/v1/result/" in netjail.calls[0].url
        assert out["hashes"] == [f"{i:064x}" for i in range(60)]
        d = out["results"]["urlscan"]["data"]
        assert len(d["requests"]) == 60 and d["resource_hashes"] == 60 and "hashes" not in d

    def test_default_still_reads_the_main_document(self, netjail, keys_file) -> None:  # noqa: ANN001
        keys_file(URLSCAN_API_KEY="FAKEURLSCANkey0123456789abcd")
        netjail.responder = lambda m, url, kw: (make_response(url, 200, _result_json(3)) if "/result/" in url
                                                else make_response(url, 200, "<html></html>", content_type="text/plain"))
        out = _svc().urlscan_result(UUID, dom=False, scripts=False)
        assert any("/responses/" in c.url for c in netjail.calls)
        assert len(out["results"]["urlscan"]["data"]["requests"]) == 3


class TestOneCacheFile:
    def test_default_path_and_legacy_counters(self, monkeypatch, tmp_path, capsys) -> None:  # noqa: ANN001
        monkeypatch.delenv("CACHE_PATH", raising=False)
        monkeypatch.setenv("STEALTHOPS_KEYS_DIR", str(tmp_path / "keys"))
        work = tmp_path / "work"
        (work / "cache").mkdir(parents=True)
        old = sqlite3.connect(work / "cache" / "stealthops.db")
        old.execute("CREATE TABLE provider_usage (provider TEXT NOT NULL, window TEXT NOT NULL, bucket TEXT NOT NULL,"
                    " calls INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (provider, window, bucket))")
        bucket = budget._buckets(budget._now())["month"]
        old.execute("INSERT INTO provider_usage VALUES ('shodan_search', 'month', ?, 7)", (bucket,))
        old.commit()
        old.close()
        monkeypatch.chdir(work)
        monkeypatch.setattr(cache, "_legacy_checked", set())
        path = cache._db_path()
        assert path == str(tmp_path / "keys" / "cache.db")
        assert budget.usage("shodan_search")["month"] == 7
        assert capsys.readouterr().err == ""  # migration is silent
        monkeypatch.chdir(tmp_path)  # any working directory: same file
        assert cache._db_path() == path
        monkeypatch.setenv("CACHE_PATH", str(tmp_path / "own.db"))
        assert cache._db_path() == str(tmp_path / "own.db")


def test_supported_import_path() -> None:
    import stealthops
    from stealthops.service import STABLE_METHODS
    assert stealthops.StealthService is StealthService
    assert all(callable(getattr(StealthService, m, None)) for m in STABLE_METHODS)


class TestBulkRowsFit:
    def test_rows_page_cut_with_reachable_offset(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        from helpers import _wait
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=5000")
        monkeypatch.setattr(svc_keyed.manager, "run_one",
                            lambda t, p, passive_only=True: {"source": p, "error": "http 500: " + "e" * 3000})
        targets = [f"198.51.100.{i}" for i in range(1, 61)]
        _wait(svc_keyed, svc_keyed.bulk_lookup(targets, providers=["virustotal"]))
        job_id = next(iter(svc_keyed._bulk_jobs))
        svc_keyed.max_result_bytes = 8000  # rows are compact: a small limit makes 50 of them too big
        seen: list[str] = []
        offset = 0
        while offset is not None:
            page = svc_keyed.bulk_status(job_id, offset=offset, limit=50)
            assert 1 <= len(page["rows"]) <= 50
            seen += [r["target"] for r in page["rows"]]
            offset = page["next_rows_offset"]
        assert seen == targets  # every row reachable, none skipped
        first = svc_keyed.bulk_status(job_id, offset=0, limit=50)
        assert len(first["rows"]) < 50 and first["next_rows_offset"] == len(first["rows"])
        assert any("rows page cut" in w for w in first["warnings"])


class TestBulkEntitiesPerTarget:
    def _run(self, svc, monkeypatch):  # noqa: ANN001
        from helpers import _wait
        shared = f"shared.{TARGET_DOMAIN}"
        monkeypatch.setattr(svc.manager, "run_one", lambda t, p, passive_only=True: {
            "source": "dnsdb", "target_type": "ip", "ip": t,
            "rdata_records": [{"rrname": shared, "rrtype": "A", "rdata": [t]},
                              {"rrname": f"own-{t.replace('.', '-')}.{TARGET_DOMAIN}", "rrtype": "A", "rdata": [t]}]})
        targets = [f"198.51.100.{i}" for i in range(1, 13)]
        _wait(svc, svc.bulk_lookup(targets, providers=["dnsdb"]))
        job = next(iter(svc._bulk_jobs))
        return shared, targets, svc.bulk_status(job, limit=50)

    def test_library_mode_keeps_every_target(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        svc_keyed.max_result_bytes = None
        shared, targets, out = self._run(svc_keyed, monkeypatch)
        m = next(e for e in out["entities"] if e["value"] == shared)
        assert m["target_count"] == 12 and sorted(m["targets"]) == sorted(targets)
        row = out["rows"][0]
        own = f"own-{row['target'].replace('.', '-')}.{TARGET_DOMAIN}"
        assert {(e["type"], e["value"]) for e in row["entities"]} == {("domain", shared), ("domain", own)}
        assert all(e["sources"] == ["dnsdb"] for e in row["entities"])

    def test_default_mode_shape_unchanged(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        shared, _, out = self._run(svc_keyed, monkeypatch)
        m = next(e for e in out["entities"] if e["value"] == shared)
        assert m["target_count"] == 12 and len(m["targets"]) == 10
        assert "entities" not in out["rows"][0]


class TestVersionCheck:
    def test_source_checkout_newer_on_disk(self, monkeypatch, tmp_path):  # noqa: ANN001
        from stealthops import versioncheck
        fake = tmp_path / "versioncheck.py"
        (tmp_path / "_version.py").write_text('__version__ = "9.9.9"\n', encoding="utf-8")
        monkeypatch.setattr(versioncheck, "__file__", str(fake))
        monkeypatch.setattr(versioncheck, "latest_known", lambda: None)
        data, warnings = versioncheck.status()
        assert data["installed_version"] == "9.9.9" and data["restart_needed"] is True
        assert "reconnect" in warnings[0] and data["server_version"] in warnings[0]

    def test_same_version_and_update_available(self, monkeypatch):  # noqa: ANN001
        from stealthops import versioncheck
        from stealthops._version import __version__
        monkeypatch.setattr(versioncheck, "installed_version", lambda: (__version__, "test"))
        monkeypatch.setattr(versioncheck, "latest_known", lambda: None)
        data, warnings = versioncheck.status()
        assert data["restart_needed"] is False and warnings == []
        monkeypatch.setattr(versioncheck, "latest_known", lambda: "99.0.0")
        data, warnings = versioncheck.status()
        assert data["update_available"] and "stealthops --update" in warnings[0]

    def test_frozen_binary_replaced(self, monkeypatch, tmp_path):  # noqa: ANN001
        import os
        import subprocess
        from stealthops import versioncheck
        exe = tmp_path / "stealthops.exe"
        exe.write_bytes(b"x")
        monkeypatch.setattr(versioncheck.sys, "frozen", True, raising=False)
        monkeypatch.setattr(versioncheck.sys, "executable", str(exe))
        os.utime(exe, (versioncheck._START - 100, versioncheck._START - 100))
        assert versioncheck.installed_version()[0] == versioncheck.__version__
        os.utime(exe, (versioncheck._START + 100, versioncheck._START + 100))
        calls = []

        def fake_run(cmd, **kw):  # noqa: ANN001, ANN202
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="StealthOps 9.9.9\n")
        monkeypatch.setattr(versioncheck.subprocess, "run", fake_run)
        versioncheck._cache.clear()
        assert versioncheck.installed_version()[0] == "9.9.9"
        assert versioncheck.installed_version()[0] == "9.9.9" and len(calls) == 1   # cached per file

    def test_list_providers_carries_versions(self, svc):  # noqa: ANN001
        out = svc.list_providers()
        assert out["versions"]["server_version"] and "restart_needed" in out["versions"]
