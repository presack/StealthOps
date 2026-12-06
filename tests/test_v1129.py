"""v1.1.29: VirusTotal relationships and opt-in sample download."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path

import pytest
import requests

import budget
from conftest import FakeTor, make_response
from service import StealthService
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP, assert_no_secrets

SAMPLE = b"MZ-not-really-malware-test-bytes"
SAMPLE_SHA = hashlib.sha256(SAMPLE).hexdigest()
SIGNED = "https://vtsamples.example-storage.test/sample?GoogleAccessId=x&Signature=TOP-SECRET-SIGNATURE"


def _file_obj(sha, mal=50, name="dropper.exe"):  # noqa: ANN001
    return {"type": "file", "id": sha, "attributes": {
        "sha256": sha, "md5": "0" * 32, "meaningful_name": name, "type_description": "Win32 EXE", "size": 1234,
        "first_submission_date": 1700000000, "last_analysis_date": 1700000500, "downloadable": True,
        "popular_threat_classification": {"suggested_threat_label": "trojan.example"},
        "last_analysis_stats": {"malicious": mal, "suspicious": 0, "undetected": 70 - mal, "harmless": 0}}}


@pytest.fixture
def svc(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


class TestRelations:
    def test_domain_files_parsed_with_entities(self, netjail, svc) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            assert url.startswith(f"https://www.virustotal.com/api/v3/domains/{TARGET_DOMAIN}/")
            return make_response(url, 200, {"data": [_file_obj("a" * 64), _file_obj("b" * 64, mal=0)],
                                            "meta": {"count": 42, "cursor": "CUR"}})
        netjail.responder = responder
        out = svc.vt_relations(TARGET_DOMAIN)
        assert set(out["results"]) == {"communicating_files", "downloaded_files", "referrer_files"}
        data = out["results"]["communicating_files"]["data"]
        assert data["total"] == 42 and data["detected_in_page"] == 1
        item = data["items"][0]
        assert item["detections"] == "50/70" and item["threat_label"] == "trojan.example"
        assert item["link"] == f"https://www.virustotal.com/gui/file/{'a' * 64}" and item["first_submission"].startswith("2023-")
        hashes = {e["value"]: e for e in out["entities"] if e["type"] == "hash"}
        assert hashes["a" * 64]["source"] == "virustotal" and len(netjail.calls) == 3
        assert any("call with relationships=" in w for w in out["warnings"])
        assert_no_secrets(json.dumps(out))

    def test_hash_pivots_to_infrastructure(self, netjail, svc) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            if url.split("?")[0].endswith("/contacted_domains"):
                return make_response(url, 200, {"data": [{"type": "domain", "id": TARGET_DOMAIN, "attributes": {}}]})
            if url.split("?")[0].endswith("/contacted_ips"):
                return make_response(url, 200, {"data": [{"type": "ip_address", "id": TARGET_IP,
                                                          "attributes": {"as_owner": "Example AS"}}]})
            return make_response(url, 200, {"data": [{"type": "url", "id": "u1",
                                                      "context_attributes": {"url": f"http://{TARGET_DOMAIN}/x.exe"}}]})
        netjail.responder = responder
        out = svc.vt_relations("A" * 64)
        assert out["target"] == "a" * 64 and out["target_type"] == "file"
        assert "/api/v3/files/" + "a" * 64 + "/contacted_domains" in netjail.calls[0].url
        types = {(e["type"], e["value"]) for e in out["entities"]}
        assert ("domain", TARGET_DOMAIN) in types and ("ip", TARGET_IP) in types
        assert ("url", f"http://{TARGET_DOMAIN}/x.exe") in types

    def test_validation(self, netjail, svc) -> None:  # noqa: ANN001
        assert svc.vt_relations(TARGET_DOMAIN, ["contacted_ips"])["error"].startswith("unknown_relationship")
        assert svc.vt_relations(TARGET_DOMAIN, cursor="X")["error"] == "cursor_needs_exactly_one_relationship"
        assert svc.vt_relations("AS13335")["error"] == "vt_relations_requires_domain_ip_or_hash"
        assert netjail.calls == []

    def test_premium_relationship_error_is_explained(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 403, {"error": {"code": "ForbiddenError"}})
        out = svc.vt_relations("a" * 64, ["contacted_urls"])
        assert "premium/GTI" in out["results"]["contacted_urls"]["error"]

    def test_cursor_paging_single_relationship(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": [], "meta": {"count": 0}})
        svc.vt_relations(TARGET_IP, ["referrer_files"], cursor="NEXT")
        assert "cursor=NEXT" in netjail.calls[0].url and "/ip_addresses/" in netjail.calls[0].url


class TestDownload:
    def _responder(self, body=SAMPLE, fail=None):  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            if url.endswith("/download_url"):
                return make_response(url, 200, {"data": SIGNED})
            if fail:
                return fail
            return make_response(url, 200, body, "application/octet-stream")
        return responder

    def test_saves_read_only_evidence_and_never_leaks_signed_url(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        out = svc.vt_download(SAMPLE_SHA)
        data = out["results"]["virustotal"]["data"]
        assert data["sha256"] == SAMPLE_SHA and data["size"] == len(SAMPLE)
        path = Path(os.environ["STEALTHOPS_KEYS_DIR"]) / "evidence" / data["evidence"]["body_path"]
        assert path.read_bytes() == SAMPLE and not os.access(path, os.W_OK)
        text = json.dumps(out)
        assert "TOP-SECRET-SIGNATURE" not in text and "example-storage" not in text and "body" not in data
        assert any("never execute" in w for w in out["warnings"])
        assert budget.usage("virustotal_download")["day"] == 1
        assert_no_secrets(json.dumps(out))

    def test_hash_mismatch_saves_nothing(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = self._responder(body=b"different bytes")
        out = svc.vt_download(SAMPLE_SHA)
        assert out["error"].startswith("hash_mismatch")
        assert not (Path(os.environ["STEALTHOPS_KEYS_DIR"]) / "evidence").exists()

    def test_md5_request_accepted(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        out = svc.vt_download(hashlib.md5(SAMPLE).hexdigest())
        assert out["results"]["virustotal"]["data"]["sha256"] == SAMPLE_SHA

    def test_oversize_saves_nothing(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = self._responder(body=b"x" * 5000)
        out = svc.vt_download(hashlib.sha256(b"x" * 5000).hexdigest(), max_bytes=1024)
        assert "larger than max_bytes" in out["error"]

    def test_transport_error_hides_signed_url(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = self._responder(fail=requests.ConnectionError(f"failed to reach {SIGNED}"))
        out = svc.vt_download(SAMPLE_SHA)
        assert out["error"] == "download failed: ConnectionError" and "TOP-SECRET" not in json.dumps(out)

    def test_no_privilege(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 403, {"error": {"code": "ForbiddenError"}})
        assert "download privileges" in svc.vt_download(SAMPLE_SHA)["error"]

    def test_invalid_hash_no_call(self, netjail, svc) -> None:  # noqa: ANN001
        assert svc.vt_download("not-a-hash")["error"].startswith("invalid_hash")
        assert netjail.calls == []


async def _tools(service, **kw):  # noqa: ANN001, ANN003
    from mcp import Client
    from mcp_server import build_server
    async with Client(build_server(service, **kw)) as client:
        return {t.name: t for t in (await client.list_tools()).tools}


class TestMcpGate:
    def test_download_needs_its_own_switch(self, svc) -> None:  # noqa: ANN001
        assert "vt_download" not in asyncio.run(_tools(svc))
        assert "vt_download" not in asyncio.run(_tools(svc, allow_active=True))
        tools = asyncio.run(_tools(svc, allow_downloads=True))
        assert "DOWNLOADS LIVE MALWARE" in tools["vt_download"].description
        assert tools["vt_download"].annotations.read_only_hint is False
        assert "active_fetch" not in tools and tools["vt_relations"].annotations.read_only_hint
