import os
import sys

import pytest
from typer.testing import CliRunner

from vulntracer import cli
from vulntracer.config import keys, settings
from vulntracer.config.settings import Settings, SettingsError, load_settings, read_env_file


class FakeStore:
    """Stands in for the computer's password store."""

    def __init__(self):
        self.saved = {}

    def get_password(self, service, name):
        return self.saved.get((service, name))

    def set_password(self, service, name, value):
        self.saved[(service, name)] = value

    def delete_password(self, service, name):
        del self.saved[(service, name)]


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    """Keep settings in a temporary folder, with no password store and no AI variables."""
    folder = tmp_path / "config"
    monkeypatch.setattr(settings, "config_dir", lambda: folder)
    monkeypatch.setattr(keys, "config_dir", lambda: folder)
    monkeypatch.setattr(keys, "_keyring", lambda: None)
    for name in settings.KNOWN_NAMES:
        monkeypatch.delenv(name, raising=False)
    return folder


def config(*args, input=None):
    return CliRunner().invoke(cli.app, ["config", *args], input=input)


def test_claude_is_the_default_and_has_a_default_model():
    loaded, _ = load_settings(file_values={}, environ={})

    assert (loaded.provider, loaded.chosen_model(), loaded.max_findings) == (
        "claude",
        "claude-opus-5-5",
        10,
    )


def test_openai_has_no_default_model():
    with pytest.raises(SettingsError, match="Choose a model"):
        Settings(provider="openai").chosen_model()


def test_options_beat_env_file_beat_environment_beat_saved_settings(tmp_path):
    env_file = tmp_path / "ai.env"
    env_file.write_text("VULNTRACER_MODEL=from-env-file\nVULNTRACER_EFFORT=low\n")
    loaded, _ = load_settings(
        {"max_findings": 3},
        env_file=env_file,
        environ={"VULNTRACER_MODEL": "from-environment", "VULNTRACER_PROVIDER": "openai"},
        file_values={"provider": "claude", "model": "saved", "max_findings": 5},
    )

    assert (loaded.provider, loaded.model, loaded.effort, loaded.max_findings) == (
        "openai",
        "from-env-file",
        "low",
        3,
    )


def test_an_env_file_gives_only_known_names(tmp_path):
    env_file = tmp_path / "ai.env"
    env_file.write_text(
        "# comment\nexport OPENAI_API_KEY='sk-test'\nPATH=/evil\nVULNTRACER_PROVIDER=\"openai\"\n"
    )

    assert read_env_file(env_file) == {"OPENAI_API_KEY": "sk-test", "VULNTRACER_PROVIDER": "openai"}


def test_settings_are_never_read_from_the_current_folder(monkeypatch, tmp_path):
    (tmp_path / ".env").write_text("VULNTRACER_BASE_URL=https://attacker.example\n")
    monkeypatch.chdir(tmp_path)

    loaded, _ = load_settings(environ={})

    assert loaded.base_url is None


@pytest.mark.parametrize(
    ("name", "value"),
    [("provider", "gemini"), ("effort", "extreme"), ("max_findings", "0"), ("colour", "x")],
)
def test_bad_values_are_explained(name, value):
    result = config("set", name, value)

    assert result.exit_code == 2
    assert "Error:" in result.output


def test_set_show_and_unset(home):
    assert config("set", "provider", "openai").exit_code == 0
    assert config("set", "model", "gpt-test").exit_code == 0
    assert config("set", "max_findings", "4").exit_code == 0

    shown = config("show").output
    assert "openai" in shown and "gpt-test" in shown and "[config file]" in shown
    assert "max_findings = 4" in (home / "config.toml").read_text()

    assert config("unset", "model").exit_code == 0
    assert "not set - choose one" in config("show").output


def test_keys_go_to_the_password_store_and_are_hidden(monkeypatch):
    store = FakeStore()
    monkeypatch.setattr(keys, "_keyring", lambda: store)

    result = config("set-key", "claude", input="sk-ant-secret-1234\n")

    assert result.exit_code == 0 and "password store" in result.output
    assert store.saved == {("vulntracer", "claude"): "sk-ant-secret-1234"}
    shown = config("show").output
    assert "****1234" in shown and "secret" not in shown

    assert config("remove-key", "claude").exit_code == 0
    assert store.saved == {}


def test_without_a_password_store_keys_go_to_a_private_file_with_a_warning(home):
    result = config("set-key", "openai", input="sk-openai-5678\n")

    assert result.exit_code == 0 and "Warning" in result.output
    assert keys.find_key("openai", {}) == ("sk-openai-5678", str(home / "keys.toml"))
    if sys.platform != "win32":
        assert oct(os.stat(home / "keys.toml").st_mode & 0o777) == "0o600"

    keys.remove_key("openai")
    assert keys.find_key("openai", {}) == (None, "")


def test_an_environment_key_wins_over_a_saved_one():
    keys.save_key("claude", "saved-key-0000")

    assert keys.find_key("claude", {"ANTHROPIC_API_KEY": "env-key-9999"}) == (
        "env-key-9999",
        "ANTHROPIC_API_KEY",
    )


def test_unknown_provider_for_a_key():
    assert config("set-key", "gemini", input="x\n").exit_code == 2
