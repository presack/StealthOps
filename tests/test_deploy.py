"""Container / cloud deployment: no unauthenticated personal mode, real variable names, proxy trust."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _env_example_names() -> set[str]:
    names = set()
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        line = line.strip().lstrip("#").strip()
        if "=" in line and line.split("=", 1)[0].isupper():
            names.add(line.split("=", 1)[0].strip())
    return names


def test_env_example_lists_every_container_key() -> None:
    from stealthops.enrichment import PROVIDER_SPECS
    from stealthops.enrichment.manager import OPTIONAL_KEY_ENV
    names = _env_example_names()
    for name, spec in PROVIDER_SPECS.items():
        if spec.env_vars and not spec.personal_only:
            assert spec.env_vars[0] in names, f"{name}: {spec.env_vars[0]} missing from .env.example"
    for var in OPTIONAL_KEY_ENV.values():
        assert var in names
    assert {"TRAINING_MODE", "TRAINING_AUTH_USER", "TRAINING_AUTH_PASS", "SERVER_MODE", "FERNET_KEY"} <= names


def test_no_unread_cloud_variables() -> None:
    for path in (".env.example", "docker-compose.yml", "Dockerfile"):
        assert "CLOUD_" not in (ROOT / path).read_text(encoding="utf-8"), path


def test_deploy_scripts_use_the_image_port() -> None:
    for path in ("deploy/gcp.sh", "deploy/azure.sh"):
        text = (ROOT / path).read_text(encoding="utf-8")
        assert "8080" not in text and "8000" in text and "require_hosted_mode" in text, path


@pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX shell")
class TestEntrypoint:
    def _run(self, env: dict) -> subprocess.CompletedProcess:
        script = str(ROOT / "deploy" / "docker-entrypoint.sh")
        return subprocess.run(["sh", script, "echo", "ran"], env={"PATH": os.environ["PATH"], **env},
                              capture_output=True, text=True, timeout=30)

    def test_explicit_command_runs(self) -> None:
        assert self._run({}).stdout.strip() == "ran"

    def test_default_start_refuses_personal_mode(self) -> None:
        script = str(ROOT / "deploy" / "docker-entrypoint.sh")
        done = subprocess.run(["sh", script], env={"PATH": os.environ["PATH"]},
                              capture_output=True, text=True, timeout=30)
        assert done.returncode == 64 and "TRAINING_MODE" in done.stderr


def test_forwarded_allow_ips_from_environment(isolated_env, monkeypatch) -> None:  # noqa: ANN001
    from stealthops import cli
    seen: dict = {}
    fake_uvicorn = type(sys)("uvicorn")
    fake_uvicorn.run = lambda app, **kw: seen.update(kw)
    monkeypatch.setitem(sys.modules, "uvicorn", fake_uvicorn)
    monkeypatch.setattr(cli, "internet_available", lambda timeout=1.0: True)
    monkeypatch.setattr("stealthops.feeds.warm_up", lambda: None)
    monkeypatch.setattr("stealthops.web_ui.build_app", lambda **kw: object())
    args = argparse.Namespace(tor_update="auto", tor_update_manifest=None, prefer_system_tor=False,
                              mode=None, host="127.0.0.1", port=5000, allow_remote_personal=False)
    monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
    cli.run_web(args)
    assert seen["forwarded_allow_ips"] == "127.0.0.1"
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "*")
    cli.run_web(args)
    assert seen["forwarded_allow_ips"] == "*"
