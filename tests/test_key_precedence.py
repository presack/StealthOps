"""keys.env wins over environment variables everywhere; providers / set-key show the variable names."""

from __future__ import annotations

import os

from stealthops import keystore
from stealthops.enrichment import EnrichmentManager, OPTIONAL_KEY_ENV, PROVIDER_SPECS

ENV_KEY = "env-key-0000000000aaaa"
FILE_KEY = "file-key-000000000bbbb"


def _write(data: dict[str, str]) -> None:
    keystore._write_file(data)


class TestPrecedence:
    def test_keys_env_wins_at_startup(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", ENV_KEY)
        _write({"VIRUSTOTAL_API_KEY": FILE_KEY})
        keystore.load_into_environ()
        assert os.environ["VIRUSTOTAL_API_KEY"] == FILE_KEY
        assert keystore.key_source("VIRUSTOTAL_API_KEY") == "keys.env"
        assert keystore.get_all()["virustotal"]["source_label"] == "keys.env"

    def test_removing_from_keys_env_falls_back_to_the_variable(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", ENV_KEY)
        assert keystore.set_key("virustotal", FILE_KEY)
        assert os.environ["VIRUSTOTAL_API_KEY"] == FILE_KEY
        assert keystore.delete_key("virustotal")
        assert os.environ["VIRUSTOTAL_API_KEY"] == ENV_KEY
        info = keystore.get_all()["virustotal"]
        assert info["source"] == "env" and info["source_label"] == "environment"

    def test_removed_by_another_process(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.delenv("SHODAN_API_KEY", raising=False)
        _write({"SHODAN_API_KEY": FILE_KEY})
        keystore.sync_into_environ()
        assert os.environ["SHODAN_API_KEY"] == FILE_KEY
        _write({})                              # web settings page in another process cleared it
        keystore.sync_into_environ()
        assert "SHODAN_API_KEY" not in os.environ

    def test_variable_used_when_keys_env_is_empty(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("SHODAN_API_KEY", ENV_KEY)
        keystore.load_into_environ()
        keystore.sync_into_environ()
        assert os.environ["SHODAN_API_KEY"] == ENV_KEY

    def test_config_values_follow_the_same_rule(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        env_org, file_org = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
        monkeypatch.setenv("CENSYS_ORGANIZATION_ID", env_org)
        assert keystore.set_config("censys_org", file_org)
        assert os.environ["CENSYS_ORGANIZATION_ID"] == file_org
        assert keystore.delete_config("censys_org")
        assert os.environ["CENSYS_ORGANIZATION_ID"] == env_org


class TestProviderCoverage:
    def test_every_keyed_and_optional_provider_can_be_set(self, isolated_env) -> None:  # noqa: ANN001
        keyed = {n for n, s in PROVIDER_SPECS.items() if s.env_vars}
        assert keyed | set(OPTIONAL_KEY_ENV) <= set(keystore.WIZARD_ORDER)
        assert keystore.set_key("ipinfo", FILE_KEY) and os.environ["IPINFO_API_KEY"] == FILE_KEY
        info = keystore.get_all()["ipinfo"]
        assert info["optional"] and info["env_var"] == "IPINFO_API_KEY"
        assert keystore.set_key("triage", FILE_KEY) and keystore.get_all()["triage"]["env_var"] == "TRIAGE_API_KEY"


class TestProvidersTable:
    def test_key_column_names_variables_and_sources(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("SHODAN_API_KEY", "a-shodan-key-1234,second-key-5678")
        keystore.set_key("virustotal", FILE_KEY)
        manager = EnrichmentManager()
        text = "\n".join(manager.format_provider_status_lines(use_color=False, key_data=keystore.get_all()))
        assert "••••bbbb keys.env" in text and FILE_KEY not in text
        assert "••••1234 +1 environment" in text and "second-key" not in text
        assert "GREYNOISE_API_KEY" in text and "opt. IPINFO_API_KEY" in text
        flat = " ".join(text.split())  # the note wraps at the terminal width (a long key path splits phrases)
        assert "wins over environment variables" in flat and "comma-separated" in flat
        assert "win at startup" not in text


class TestWizard:
    def test_prompts_name_variables_and_env_keys_are_editable(self, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        monkeypatch.setenv("VIEWDNS_API_KEY", ENV_KEY)
        prompts: list[str] = []

        def fake_input(prompt: str) -> str:
            prompts.append(prompt)
            return FILE_KEY if "ViewDNS" in prompt else ""
        monkeypatch.setattr("builtins.input", fake_input)
        keystore.run_setup_wizard()
        out = capsys.readouterr().out
        assert "wins over environment variables" in " ".join(out.split())
        assert any("(VIRUSTOTAL_API_KEY;" in p for p in prompts)
        viewdns = next(p for p in prompts if "ViewDNS" in p)
        assert "VIEWDNS_API_KEY" in viewdns and "from the environment" in viewdns
        assert keystore._read_file()["VIEWDNS_API_KEY"] == FILE_KEY
        assert os.environ["VIEWDNS_API_KEY"] == FILE_KEY
        assert any("optional" in p and "IPINFO_API_KEY" in p for p in prompts)
