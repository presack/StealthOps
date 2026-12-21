"""Web dashboard: cross-site request protection, Host allow-list, route-mode fallback,
training credentials and the personal-mode loopback rule."""

from __future__ import annotations

import re

import pytest
from starlette.testclient import TestClient

from stealthops import web_security


@pytest.fixture
def app(netjail, isolated_env, monkeypatch):  # noqa: ANN001, ANN201
    from stealthops import web_ui
    monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
    monkeypatch.setattr(web_ui.TorEngine, "ensure_tor", lambda self, *a, **k: False)
    monkeypatch.setattr(web_ui.TorEngine, "verify_circuit", lambda self, *a, **k: False)
    monkeypatch.setattr(web_ui.TorEngine, "preview_update_source", lambda self: "")
    return web_ui.build_app(route_mode="stealth")


def _client(app) -> TestClient:  # noqa: ANN001
    return TestClient(app, base_url="http://127.0.0.1:5000")


def _token(client: TestClient) -> str:
    page = client.get("/").text
    m = re.search(r"name='csrf-token' content='([0-9a-f]+)'", page)
    assert m, "page carries the token"
    assert f"name='csrf_token' value='{m.group(1)}'" in page  # and every POST form
    return m.group(1)


class TestCrossSite:
    def test_cross_origin_post_refused(self, app) -> None:  # noqa: ANN001
        client = _client(app)
        token = _token(client)
        resp = client.post("/mode", data={"route_mode": "public", "csrf_token": token},
                           headers={"Origin": "https://evil.example"})
        assert resp.status_code == 403 and "another site" in resp.text

    def test_sec_fetch_site_cross_site_refused(self, app) -> None:  # noqa: ANN001
        client = _client(app)
        token = _token(client)
        resp = client.post("/mode", data={"route_mode": "public", "csrf_token": token},
                           headers={"Sec-Fetch-Site": "cross-site"})
        assert resp.status_code == 403

    def test_missing_token_refused(self, app) -> None:  # noqa: ANN001
        resp = _client(app).post("/mode", data={"route_mode": "public"})
        assert resp.status_code == 403 and "CSRF" in resp.text

    def test_same_origin_with_token_allowed(self, app) -> None:  # noqa: ANN001
        client = _client(app)
        token = _token(client)
        resp = client.post("/mode", data={"route_mode": "strict", "csrf_token": token},
                           headers={"Origin": "http://127.0.0.1:5000", "Sec-Fetch-Site": "same-origin"})
        assert resp.status_code == 200 and "Routing mode set to strict" in resp.text

    def test_header_token_for_scripts(self, app) -> None:  # noqa: ANN001
        client = _client(app)
        token = _token(client)
        resp = client.post("/mode", data={"route_mode": "strict"}, headers={"X-CSRF-Token": token})
        assert resp.status_code == 200

    def test_settings_post_refused_cross_site(self, app) -> None:  # noqa: ANN001
        resp = _client(app).post("/settings", data={"key_shodan": "x"}, headers={"Origin": "null"})
        assert resp.status_code == 403


class TestHostCheck:
    def test_rebinding_host_refused(self, app) -> None:  # noqa: ANN001
        client = TestClient(app, base_url="http://rebind.example:5000")
        assert client.get("/").status_code == 400

    def test_loopback_names_allowed(self, app) -> None:  # noqa: ANN001
        for base in ("http://localhost:5000", "http://127.0.0.1:5000"):
            assert TestClient(app, base_url=base).get("/").status_code == 200

    def test_host_only(self) -> None:
        assert web_security.host_only("[::1]:5000") == "::1"
        assert web_security.host_only("LocalHost:80") == "localhost"
        assert web_security.host_only("2001:db8::1") == "2001:db8::1"


class TestRouteModeFallback:
    def test_query_without_route_mode_never_public(self, app, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import StealthQueryEngine
        seen: list[str] = []

        def fake_run_all(self, target, include_headers=True):  # noqa: ANN001, ANN202
            seen.append(self.config.route_mode)
            return {"address": {"query": target}}
        monkeypatch.setattr(StealthQueryEngine, "run_all", fake_run_all)
        client = _client(app)
        token = _token(client)
        resp = client.post("/query", data={"target": "evil-target.example", "csrf_token": token})
        assert resp.status_code == 200
        assert seen == ["stealth"]

    def test_query_does_not_change_shared_mode(self, app, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "run_all", lambda self, t, include_headers=True: {"address": {"query": t}})
        client = _client(app)
        token = _token(client)
        client.post("/query", data={"target": "evil-target.example", "route_mode": "public", "csrf_token": token})
        assert "Privacy Shield: PUBLIC MODE" not in client.get("/").text


class TestTrainingCredentials:
    def test_training_mode_needs_credentials(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import web_ui
        monkeypatch.setenv("TRAINING_MODE", "1")
        monkeypatch.delenv("TRAINING_AUTH_USER", raising=False)
        monkeypatch.delenv("TRAINING_AUTH_PASS", raising=False)
        with pytest.raises(RuntimeError, match="TRAINING_AUTH_USER"):
            web_ui.build_app()
        monkeypatch.setenv("TRAINING_AUTH_USER", "trainer")
        monkeypatch.setenv("TRAINING_AUTH_PASS", "")
        with pytest.raises(RuntimeError):
            web_ui.build_app()

    def test_empty_basic_auth_refused(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import web_ui
        monkeypatch.setenv("TRAINING_MODE", "1")
        monkeypatch.setenv("TRAINING_AUTH_USER", "trainer")
        monkeypatch.setenv("TRAINING_AUTH_PASS", "s3cret-pass")
        client = TestClient(web_ui.build_app(), base_url="https://training.example")
        assert client.get("/", headers={"Authorization": "Basic Og=="}).status_code == 401
        assert client.get("/", auth=("trainer", "s3cret-pass")).status_code == 200


class TestRemotePersonal:
    def test_non_loopback_refused_in_personal_mode(self, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.delenv("SERVER_MODE", raising=False)
        monkeypatch.delenv("TRAINING_MODE", raising=False)
        assert web_security.remote_personal_refusal("0.0.0.0")
        assert web_security.remote_personal_refusal("192.0.2.10")
        assert web_security.remote_personal_refusal("127.0.0.1") is None
        assert web_security.remote_personal_refusal("localhost") is None
        assert web_security.remote_personal_refusal("0.0.0.0", allow=True) is None

    def test_hosted_modes_may_bind_anywhere(self, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("SERVER_MODE", "1")
        assert web_security.remote_personal_refusal("0.0.0.0") is None

    def test_cli_refuses(self, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        from stealthops import cli
        monkeypatch.delenv("SERVER_MODE", raising=False)
        monkeypatch.delenv("TRAINING_MODE", raising=False)
        monkeypatch.setattr("sys.argv", ["stealthops", "--web", "--host", "0.0.0.0"])
        assert cli.main() == 2
        assert "refusing to serve the personal dashboard" in capsys.readouterr().err

    def test_console_refuses(self, monkeypatch, capsys) -> None:  # noqa: ANN001
        import argparse
        from stealthops import console
        monkeypatch.delenv("SERVER_MODE", raising=False)
        monkeypatch.delenv("TRAINING_MODE", raising=False)
        started: list = []
        monkeypatch.setattr(console, "run_web_background", lambda *a, **k: started.append(a))
        session = console.ConsoleSession.__new__(console.ConsoleSession)
        session.args = argparse.Namespace(host="127.0.0.1", port=5000)
        session.web_process = None
        session._cmd_web("web 0.0.0.0 5000", ["web", "0.0.0.0", "5000"], "web")
        assert not started and "refusing" in capsys.readouterr().out


class TestKeysNeverSentBack:
    def test_server_mode_settings_masks_keys(self, netjail, isolated_env, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        from cryptography.fernet import Fernet
        from stealthops import auth, web_ui
        monkeypatch.setenv("SERVER_MODE", "1")
        monkeypatch.setenv("FERNET_KEY", Fernet.generate_key().decode())
        monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "auth.db"))
        monkeypatch.setattr(web_ui.TorEngine, "preview_update_source", lambda self: "")
        auth.create_user("tester", "pw-123456789")
        auth.set_key("tester", "shodan", "synthetic-key-9876")
        client = TestClient(web_ui.build_app(), base_url="https://srv.example")
        token = re.search(r"name='csrf_token' value='(\w+)'", client.get("/login").text).group(1)
        client.post("/login", data={"username": "tester", "password": "pw-123456789", "csrf_token": token},
                    follow_redirects=False)
        page = client.get("/settings").text
        assert "synthetic-key-9876" not in page and "••••9876" in page
        assert "copyKey(\"ki_shodan\"" not in page

    def test_remote_personal_masks_keys(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import keystore, web_ui
        monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
        monkeypatch.setattr(web_ui.TorEngine, "preview_update_source", lambda self: "")
        keystore.set_key("shodan", "synthetic-key-5432")
        local = TestClient(web_ui.build_app(), base_url="http://127.0.0.1:5000").get("/settings").text
        assert "synthetic-key-5432" in local  # the local dashboard keeps Show / Copy
        remote = TestClient(web_ui.build_app(host="0.0.0.0", allow_remote_personal=True),
                            base_url="http://192.0.2.10:5000").get("/settings").text
        assert "synthetic-key-5432" not in remote and "••••5432" in remote


class TestLoginThrottle:
    def test_backoff_per_ip_and_user(self) -> None:
        now = [1000.0]
        t = web_security.LoginThrottle(free=3, base=10, cap=60, window=600, clock=lambda: now[0])
        for _ in range(3):
            assert t.wait_seconds("192.0.2.1", "alice") == 0
            t.failed("192.0.2.1", "alice")
        assert t.wait_seconds("192.0.2.1", "alice") == 10
        assert t.wait_seconds("198.51.100.7", "alice") == 10   # same user from elsewhere
        assert t.wait_seconds("192.0.2.1", "bob") == 10        # same IP, other user
        assert t.wait_seconds("198.51.100.7", "bob") == 0
        now[0] += 11
        t.failed("192.0.2.1", "alice")
        assert t.wait_seconds("192.0.2.1", "alice") == 20      # doubles
        for _ in range(5):
            t.failed("192.0.2.1", "alice")
        assert t.wait_seconds("192.0.2.1", "alice") == 60      # capped
        t.succeeded("192.0.2.1", "alice")
        assert t.wait_seconds("192.0.2.1", "alice") == 0

    def test_server_login_throttled(self, netjail, isolated_env, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        from cryptography.fernet import Fernet
        from stealthops import auth, web_ui
        monkeypatch.setenv("SERVER_MODE", "1")
        monkeypatch.setenv("FERNET_KEY", Fernet.generate_key().decode())
        monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "auth.db"))
        auth.create_user("tester", "pw-123456789")
        client = TestClient(web_ui.build_app(), base_url="https://srv.example")
        token = re.search(r"name='csrf_token' value='(\w+)'", client.get("/login").text).group(1)
        codes = [client.post("/login", data={"username": "tester", "password": "wrong", "csrf_token": token},
                             follow_redirects=False).status_code for _ in range(6)]
        assert codes[:5] == [401] * 5 and codes[5] == 429
        right = client.post("/login", data={"username": "tester", "password": "pw-123456789", "csrf_token": token},
                            follow_redirects=False)
        assert right.status_code == 429  # even the right password waits out the back-off


class TestFetchHeadersDefault:
    def _staged(self, monkeypatch, seen):  # noqa: ANN001, ANN202
        from stealthops.core_ops import StealthQueryEngine

        def fake_staged(self, target, on_update=None, include_headers=True):  # noqa: ANN001, ANN202
            seen.append(include_headers)
            headers = {"url": target, "headers": {"Server": "x"}} if include_headers else {"url": target, "skipped": True}
            return {"address": {"query": target}, "headers": headers}
        monkeypatch.setattr(StealthQueryEngine, "run_all_staged", fake_staged)

    def _run(self, app, client, token, extra):  # noqa: ANN001, ANN202
        import json
        import time
        from stealthops import web_ui
        web_ui.internet_available = lambda timeout=1.0: True
        job = client.post("/query/start", data={"target": "evil-target.example", "csrf_token": token, **extra}).json()
        for _ in range(3000):
            status = client.get(f"/query/status/{job['job_id']}").json()
            if status.get("done"):
                return status
            time.sleep(0.01)
        raise AssertionError(json.dumps(status)[:200])

    def test_off_by_default_and_sticky(self, app, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import web_ui
        monkeypatch.setattr(web_ui, "internet_available", lambda timeout=1.0: True)
        seen: list[bool] = []
        self._staged(monkeypatch, seen)
        client = _client(app)
        token = _token(client)
        assert "name='fetch_headers' value='1' " in client.get("/").text  # unchecked
        status = self._run(app, client, token, {})
        assert seen == [False] and "Not fetched: the target would see" in status["html"]
        assert "Fetch now" in status["html"]
        self._run(app, client, token, {"fetch_headers": "1"})
        assert seen == [False, True]  # the cached result without headers didn't answer it
        assert "name='fetch_headers' value='1' checked" in client.get("/").text


class TestAuthDbLocation:
    def test_default_next_to_keys(self, isolated_env, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        from stealthops import auth, keystore
        monkeypatch.delenv("AUTH_DB_PATH", raising=False)
        monkeypatch.chdir(tmp_path)
        assert auth._db_path() == str(keystore._keys_dir() / "auth.db")
        legacy = tmp_path / "cache" / "auth.db"
        legacy.parent.mkdir()
        legacy.write_bytes(b"")
        assert auth._db_path() == auth._LEGACY_DB  # an existing pre-1.1.73 database keeps working
        monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "x.db"))
        assert auth._db_path() == str(tmp_path / "x.db")


def test_cli_hash_goes_to_file_lookup(isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
    from stealthops import cli
    from stealthops.service import StealthService
    seen: list[str] = []
    monkeypatch.setattr(StealthService, "file_lookup",
                        lambda self, h, fresh=False: seen.append(h) or {"ok": True, "tool": "file_lookup", "results": {}})
    monkeypatch.setattr(cli, "StealthQueryEngine", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no DNS")))
    monkeypatch.setattr("sys.argv", ["stealthops", "a" * 64, "--json"])
    assert cli.main() == 0 and seen == ["a" * 64]
